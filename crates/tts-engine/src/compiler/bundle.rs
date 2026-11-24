use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use oxc_allocator::Allocator;
use oxc_ast::ast::{self, Declaration, ImportDeclarationSpecifier, ModuleExportName, Statement};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};

use super::allow::{self, Refused};

pub(crate) struct ImportBinding<'a> {
    pub target_module: usize,
    pub imported: &'a str,
    pub local: &'a str,
    pub local_span: Span,
    pub type_only: bool,
}

pub(crate) struct Module<'a> {
    pub shown: String,
    pub source: &'a str,
    pub program: ast::Program<'a>,
    pub imports: Vec<ImportBinding<'a>>,
    pub is_entry: bool,
}

pub(crate) fn line_col(source: &str, byte_offset: u32) -> (u32, u32) {
    let mut end = (byte_offset as usize).min(source.len());
    while end > 0 && !source.is_char_boundary(end) {
        end -= 1;
    }
    let before = &source[..end];
    let line_start = before.rfind('\n').map_or(0, |at| at + 1);
    let line = before.matches('\n').count() as u32 + 1;
    let col = before[line_start..].encode_utf16().count() as u32 + 1;
    (line, col)
}

pub(crate) fn format_refused(shown: &str, source: &str, refused: Refused) -> String {
    let (line, col) = line_col(source, refused.at);
    format!("{shown}:{line}:{col}: {}", refused.what)
}

pub(crate) fn parse_single<'a>(
    shown: String,
    source: &'a str,
    allocator: &'a Allocator,
    is_entry: bool,
) -> Result<ast::Program<'a>, String> {
    allow::nesting(source).map_err(|r| format_refused(&shown, source, r))?;
    let parsed = Parser::new(allocator, source, SourceType::ts().with_module(true)).parse();
    if let Some(error) = parsed.diagnostics.errors().next() {
        let at = error.labels.first().map_or(0, |label| label.offset());
        return Err(format_refused(
            &shown,
            source,
            Refused {
                at,
                what: error.message.to_string(),
            },
        ));
    }
    let _ = is_entry;
    Ok(parsed.program)
}

fn export_name<'a>(name: &ModuleExportName<'a>, allocator: &'a Allocator) -> Option<&'a str> {
    match name {
        ModuleExportName::IdentifierName(id) => Some(allocator.alloc_str(&id.name)),
        ModuleExportName::IdentifierReference(id) => Some(allocator.alloc_str(&id.name)),
        ModuleExportName::StringLiteral(_) => None,
    }
}

pub(crate) fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.is_absolute() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

pub fn display_path_from(path: &Path, anchor_dir: Option<&Path>) -> String {
    let cwd = std::env::current_dir().ok().map(|c| lexical_normalize(&c));
    let abs = if path.is_absolute() {
        lexical_normalize(path)
    } else if let Some(ref c) = cwd {
        lexical_normalize(&c.join(path))
    } else {
        lexical_normalize(path)
    };
    if let Some(ref c) = cwd
        && let Ok(rel) = abs.strip_prefix(c)
        && !rel.as_os_str().is_empty()
    {
        return rel.to_string_lossy().into_owned();
    }
    if let Some(anchor) = anchor_dir {
        let abs_anchor = if anchor.is_absolute() {
            lexical_normalize(anchor)
        } else if let Some(ref c) = cwd {
            lexical_normalize(&c.join(anchor))
        } else {
            lexical_normalize(anchor)
        };
        if let Ok(rel) = abs.strip_prefix(&abs_anchor)
            && !rel.as_os_str().is_empty()
        {
            return rel.to_string_lossy().into_owned();
        }
    }
    abs.to_string_lossy().into_owned()
}

pub(crate) fn load_graph<'a>(
    entry: &Path,
    allocator: &'a Allocator,
) -> Result<Vec<Module<'a>>, String> {
    let entry_logical = lexical_normalize(entry);
    let entry_shown = entry_logical.to_string_lossy().into_owned();
    let entry_canon = fs::canonicalize(entry).map_err(|e| format!("{entry_shown}: {e}"))?;
    let mut done: HashMap<PathBuf, usize> = HashMap::new();
    let mut visiting: Vec<PathBuf> = Vec::new();
    let mut modules: Vec<Module<'a>> = Vec::new();
    load_rec(
        &entry_canon,
        &entry_logical,
        entry_shown,
        true,
        allocator,
        &mut done,
        &mut visiting,
        &mut modules,
    )?;
    Ok(modules)
}

#[allow(clippy::too_many_arguments)]
fn load_rec<'a>(
    canon: &Path,
    logical: &Path,
    shown: String,
    is_entry: bool,
    allocator: &'a Allocator,
    done: &mut HashMap<PathBuf, usize>,
    visiting: &mut Vec<PathBuf>,
    modules: &mut Vec<Module<'a>>,
) -> Result<usize, String> {
    if let Some(&idx) = done.get(canon) {
        return Ok(idx);
    }
    let raw_source = fs::read_to_string(canon).map_err(|e| format!("{shown}: {e}"))?;
    let source = allocator.alloc_str(&raw_source);
    let program = parse_single(shown.clone(), source, allocator, is_entry)?;

    visiting.push(canon.to_path_buf());
    let parent_dir = canon.parent().unwrap_or_else(|| Path::new("."));
    let logical_dir = logical.parent().unwrap_or_else(|| Path::new("."));
    let mut imports = Vec::new();

    for statement in &program.body {
        let Statement::ImportDeclaration(import_decl) = statement else {
            continue;
        };
        let Some(spec) = import_decl.source.value.as_str() else {
            return Err(format_refused(
                &shown,
                source,
                Refused {
                    at: import_decl.source.span.start,
                    what: "import specifier must be valid UTF-8".to_string(),
                },
            ));
        };
        if !(spec.starts_with("./") || spec.starts_with("../")) || !spec.ends_with(".ts") {
            return Err(format_refused(
                &shown,
                source,
                Refused {
                    at: import_decl.source.span.start,
                    what: format!(
                        "import specifier {spec:?} is not allowed (must be a relative ./ or ../ .ts file)"
                    ),
                },
            ));
        }
        if import_decl.with_clause.is_some() {
            return Err(format_refused(
                &shown,
                source,
                Refused {
                    at: import_decl.span.start,
                    what: "import attributes are not allowed".to_string(),
                },
            ));
        }
        let Some(specifiers) = &import_decl.specifiers else {
            return Err(format_refused(
                &shown,
                source,
                Refused {
                    at: import_decl.span.start,
                    what: "side-effect-only imports without named bindings are not allowed"
                        .to_string(),
                },
            ));
        };
        let joined = parent_dir.join(spec);
        let child_canon = fs::canonicalize(&joined).map_err(|e| {
            format_refused(
                &shown,
                source,
                Refused {
                    at: import_decl.source.span.start,
                    what: format!("cannot load imported module {spec}: {e}"),
                },
            )
        })?;
        if visiting.contains(&child_canon) {
            return Err(format_refused(
                &shown,
                source,
                Refused {
                    at: import_decl.source.span.start,
                    what: format!("cyclic import involving {spec} is not allowed"),
                },
            ));
        }
        let child_logical = lexical_normalize(&logical_dir.join(spec));
        let child_shown = child_logical.to_string_lossy().into_owned();
        let target_module = load_rec(
            &child_canon,
            &child_logical,
            child_shown,
            false,
            allocator,
            done,
            visiting,
            modules,
        )?;
        for item in specifiers {
            let ImportDeclarationSpecifier::ImportSpecifier(named) = item else {
                return Err(format_refused(
                    &shown,
                    source,
                    Refused {
                        at: item.span().start,
                        what: "default and namespace imports are not allowed".to_string(),
                    },
                ));
            };
            let Some(imported) = export_name(&named.imported, allocator) else {
                return Err(format_refused(
                    &shown,
                    source,
                    Refused {
                        at: named.span.start,
                        what: "string-literal import names are not allowed".to_string(),
                    },
                ));
            };
            let type_only = import_decl.import_kind.is_type() || named.import_kind.is_type();
            imports.push(ImportBinding {
                target_module,
                imported,
                local: allocator.alloc_str(&named.local.name),
                local_span: named.local.span,
                type_only,
            });
        }
    }

    if !is_entry {
        validate_imported_module(&shown, source, &program)?;
    }

    visiting.pop();
    let idx = modules.len();
    modules.push(Module {
        shown,
        source,
        program,
        imports,
        is_entry,
    });
    done.insert(canon.to_path_buf(), idx);
    Ok(idx)
}

fn validate_imported_module(
    shown: &str,
    source: &str,
    program: &ast::Program,
) -> Result<(), String> {
    let first = program.hashbang.as_ref().map(|h| h.span);
    if let Some(span) = first.or(program.directives.first().map(|d| d.span)) {
        return Err(format_refused(
            shown,
            source,
            Refused {
                at: span.start,
                what: "a top-level statement that is not allowed: directive or hashbang"
                    .to_string(),
            },
        ));
    }
    for statement in &program.body {
        match statement {
            Statement::ImportDeclaration(_) | Statement::FunctionDeclaration(_) => {}
            Statement::TSTypeAliasDeclaration(alias)
                if alias.type_parameters.is_none() && !alias.declare => {}
            Statement::TSInterfaceDeclaration(iface)
                if !iface.declare
                    && iface.type_parameters.is_none()
                    && iface.extends.is_empty() => {}
            Statement::ExportDeclaration(export) => match &export.declaration {
                Declaration::FunctionDeclaration(_) => {}
                Declaration::VariableDeclaration(v)
                    if !v.declare
                        && v.kind == oxc_ast::ast::VariableDeclarationKind::Const
                        && matches!(
                            v.declarations.as_slice(),
                            [decl]
                                if decl.init.is_some()
                                    && matches!(
                                        &decl.id,
                                        oxc_ast::ast::BindingPattern::BindingIdentifier(id)
                                            if id.name == "start"
                                    )
                        ) => {}
                Declaration::TSTypeAliasDeclaration(alias)
                    if alias.type_parameters.is_none() && !alias.declare => {}
                Declaration::TSInterfaceDeclaration(iface)
                    if !iface.declare
                        && iface.type_parameters.is_none()
                        && iface.extends.is_empty() => {}
                Declaration::TSInterfaceDeclaration(iface) => {
                    return Err(format_refused(
                        shown,
                        source,
                        Refused {
                            at: iface.span.start,
                            what: "interface type parameters and extends are not allowed"
                                .to_string(),
                        },
                    ));
                }
                _ => {
                    return Err(format_refused(
                        shown,
                        source,
                        Refused {
                            at: export.span.start,
                            what: "imported modules may export only functions and type aliases"
                                .to_string(),
                        },
                    ));
                }
            },
            Statement::TSInterfaceDeclaration(iface) => {
                return Err(format_refused(
                    shown,
                    source,
                    Refused {
                        at: iface.span.start,
                        what: "interface type parameters and extends are not allowed".to_string(),
                    },
                ));
            }
            other => {
                return Err(format_refused(
                    shown,
                    source,
                    Refused {
                        at: other.span().start,
                        what: format!(
                            "a top-level statement that is not allowed in an imported module: {}",
                            allow::kind(other)
                        ),
                    },
                ));
            }
        }
    }
    Ok(())
}
