use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use oxc_allocator::Allocator;
use oxc_ast::ast::{self, ImportDeclarationSpecifier, ModuleExportName, Statement};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};

use super::diag::{
    self, Refused, format_refused, top_function, top_interface, top_type_alias, top_var_decl,
};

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

fn err_at<T>(shown: &str, source: &str, at: u32, what: impl Into<String>) -> Result<T, String> {
    Err(format_refused(
        shown,
        source,
        Refused {
            at,
            what: what.into(),
        },
    ))
}

pub(super) enum LoadError {
    Subset(String),
    Type {
        file: String,
        line: u32,
        col: u32,
        code: u16,
        message: String,
    },
}

impl LoadError {
    fn located(file: &str, source: &str, at: u32, code: u16, message: String) -> Self {
        let (line, col) = diag::line_col(source, at);
        Self::Type {
            file: file.to_owned(),
            line,
            col,
            code,
            message,
        }
    }

    fn io(file: &str, error: std::io::Error) -> Self {
        Self::Type {
            file: file.to_owned(),
            line: 0,
            col: 0,
            code: 5012,
            message: error.to_string(),
        }
    }

    fn render(self) -> String {
        match self {
            Self::Subset(reason) => reason,
            Self::Type {
                file,
                line: 0,
                message,
                ..
            } => format!("{file}: {message}"),
            Self::Type {
                file,
                line,
                col,
                message,
                ..
            } => format!("{file}:{line}:{col}: {message}"),
        }
    }
}

fn parse_single<'a>(
    shown: &str,
    source: &'a str,
    allocator: &'a Allocator,
) -> Result<ast::Program<'a>, LoadError> {
    diag::nesting(source).map_err(|r| LoadError::Subset(format_refused(shown, source, r)))?;
    let parsed = Parser::new(allocator, source, SourceType::ts().with_module(true)).parse();
    if let Some(error) = parsed.diagnostics.errors().next() {
        let at = error.labels.first().map_or(0, |label| label.offset());
        return Err(LoadError::located(
            shown,
            source,
            at,
            1005,
            error.message.to_string(),
        ));
    }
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
    let norm_abs = |p: &Path| match (&cwd, p.is_absolute()) {
        (Some(c), false) => lexical_normalize(&c.join(p)),
        _ => lexical_normalize(p),
    };
    let abs = norm_abs(path);
    for base in [cwd.as_deref(), anchor_dir.map(norm_abs).as_deref()]
        .into_iter()
        .flatten()
    {
        if let Ok(rel) = abs.strip_prefix(base)
            && !rel.as_os_str().is_empty()
        {
            return rel.to_string_lossy().into_owned();
        }
    }
    abs.to_string_lossy().into_owned()
}

pub fn collect_module_paths(entry: &Path) -> BTreeSet<PathBuf> {
    let cwd = std::env::current_dir().unwrap_or_default();
    let mut pending = vec![lexical_normalize(&cwd.join(entry))];
    let mut paths = BTreeSet::new();
    while let Some(path) = pending.pop() {
        if !paths.insert(path.clone()) {
            continue;
        }
        let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if canonical != path && !paths.insert(canonical.clone()) {
            continue;
        }
        let (Ok(source), Some(parent)) = (fs::read_to_string(&canonical), canonical.parent())
        else {
            continue;
        };
        if diag::nesting(&source).is_err() {
            continue;
        }
        let arena = Allocator::default();
        let parsed = Parser::new(&arena, &source, SourceType::ts().with_module(true)).parse();
        let from_ast = parsed.program.body.iter().filter_map(|stmt| {
            let specifier = match stmt {
                Statement::ImportDeclaration(import) => &import.source,
                Statement::ExportFromDeclaration(export) => &export.source,
                Statement::ExportAllDeclaration(export) => &export.source,
                _ => return None,
            };
            specifier.value.as_str()
        });
        let from_record = parsed
            .module_record
            .requested_modules
            .keys()
            .map(|key| key.as_str());
        for spec in from_ast.chain(from_record) {
            if (spec.starts_with("./") || spec.starts_with("../")) && spec.ends_with(".ts") {
                pending.push(lexical_normalize(&parent.join(spec)));
            }
        }
    }
    paths
}

fn resolve_virtual_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let norm = lexical_normalize(path);
    if let (Some(parent), Some(name)) = (norm.parent(), norm.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    norm
}

struct Loader<'a> {
    allocator: &'a Allocator,
    virtual_module: Option<(PathBuf, &'a str)>,
    typecheck: bool,
    done: HashMap<PathBuf, usize>,
    visiting: Vec<PathBuf>,
    modules: Vec<Module<'a>>,
}

impl<'a> Loader<'a> {
    fn load(
        &mut self,
        canon: &Path,
        logical: &Path,
        shown: String,
        is_entry: bool,
    ) -> Result<usize, LoadError> {
        if let Some(&idx) = self.done.get(canon) {
            return Ok(idx);
        }
        let source = match &self.virtual_module {
            Some((path, source)) if canon == path.as_path() => *source,
            _ => self
                .allocator
                .alloc_str(&fs::read_to_string(canon).map_err(|e| LoadError::io(&shown, e))?),
        };
        let program = parse_single(&shown, source, self.allocator)?;
        let err = |at: u32, what: String| {
            LoadError::Subset(format_refused(&shown, source, Refused { at, what }))
        };

        self.visiting.push(canon.to_path_buf());
        let parent_dir = canon.parent().unwrap_or_else(|| Path::new("."));
        let logical_dir = logical.parent().unwrap_or_else(|| Path::new("."));
        let mut imports = Vec::new();

        for statement in &program.body {
            let Statement::ImportDeclaration(import_decl) = statement else {
                continue;
            };
            let Some(spec) = import_decl.source.value.as_str() else {
                return Err(err(
                    import_decl.source.span.start,
                    "import specifier must be valid UTF-8".into(),
                ));
            };
            if !(spec.starts_with("./") || spec.starts_with("../")) || !spec.ends_with(".ts") {
                return Err(err(
                    import_decl.source.span.start,
                    format!(
                        "import specifier {spec:?} is not allowed (must be a relative ./ or ../ .ts file)"
                    ),
                ));
            }
            if import_decl.with_clause.is_some() {
                return Err(err(
                    import_decl.span.start,
                    "import attributes are not allowed".into(),
                ));
            }
            if !self.typecheck && import_decl.specifiers.is_none() {
                return Err(err(
                    import_decl.span.start,
                    "side-effect-only imports without named bindings are not allowed".into(),
                ));
            }
            let path = parent_dir.join(spec);
            let child_canon = match &self.virtual_module {
                Some((file, _)) if resolve_virtual_path(&path) == file.as_path() => file.clone(),
                _ => fs::canonicalize(path).map_err(|e| {
                    LoadError::located(
                        &shown,
                        source,
                        import_decl.source.span.start,
                        if import_decl.specifiers.is_none() {
                            2882
                        } else {
                            2307
                        },
                        format!("cannot load imported module {spec}: {e}"),
                    )
                })?,
            };
            if self.visiting.contains(&child_canon) {
                return Err(err(
                    import_decl.source.span.start,
                    format!("cyclic import involving {spec} is not allowed"),
                ));
            }
            let child_logical = lexical_normalize(&logical_dir.join(spec));
            let child_shown = child_logical.to_string_lossy().into_owned();
            let target_module = self.load(&child_canon, &child_logical, child_shown, false)?;
            for item in import_decl.specifiers.iter().flatten() {
                let ImportDeclarationSpecifier::ImportSpecifier(named) = item else {
                    return Err(err(
                        item.span().start,
                        "default and namespace imports are not allowed".into(),
                    ));
                };
                let Some(imported) = export_name(&named.imported, self.allocator) else {
                    return Err(err(
                        named.span.start,
                        "string-literal import names are not allowed".into(),
                    ));
                };
                imports.push(ImportBinding {
                    target_module,
                    imported,
                    local: self.allocator.alloc_str(&named.local.name),
                    local_span: named.local.span,
                    type_only: import_decl.import_kind.is_type() || named.import_kind.is_type(),
                });
            }
        }

        if !is_entry && !self.typecheck {
            validate_imported_module(&shown, source, &program).map_err(LoadError::Subset)?;
        }

        self.visiting.pop();
        let idx = self.modules.len();
        self.modules.push(Module {
            shown,
            source,
            program,
            imports,
            is_entry,
        });
        self.done.insert(canon.to_path_buf(), idx);
        Ok(idx)
    }
}

pub(crate) fn load_graph<'a>(
    entry: &Path,
    allocator: &'a Allocator,
    virtual_module: Option<(&'a Path, &'a str)>,
) -> Result<Vec<Module<'a>>, String> {
    load(entry, allocator, virtual_module, false).map_err(LoadError::render)
}

pub(super) fn load_type_graph<'a>(
    entry: &Path,
    allocator: &'a Allocator,
) -> Result<Vec<Module<'a>>, LoadError> {
    load(entry, allocator, None, true)
}

pub(super) fn load_type_graph_virtual<'a>(
    entry: &Path,
    allocator: &'a Allocator,
    virtual_module: Option<(&'a Path, &'a str)>,
) -> Result<Vec<Module<'a>>, LoadError> {
    load(entry, allocator, virtual_module, true)
}

fn load<'a>(
    entry: &Path,
    allocator: &'a Allocator,
    virtual_module: Option<(&'a Path, &'a str)>,
    typecheck: bool,
) -> Result<Vec<Module<'a>>, LoadError> {
    let entry_logical = lexical_normalize(entry);
    let entry_shown = entry_logical.to_string_lossy().into_owned();
    let virtual_resolved = virtual_module.map(|(p, src)| (resolve_virtual_path(p), src));
    let entry_canon = match &virtual_resolved {
        Some((vpath, _)) if resolve_virtual_path(entry) == vpath.as_path() => vpath.clone(),
        _ => fs::canonicalize(entry).map_err(|e| LoadError::io(&entry_shown, e))?,
    };
    let mut loader = Loader {
        allocator,
        virtual_module: virtual_resolved,
        typecheck,
        done: HashMap::new(),
        visiting: Vec::new(),
        modules: Vec::new(),
    };
    loader.load(&entry_canon, &entry_logical, entry_shown, true)?;
    Ok(loader.modules)
}

fn validate_imported_module(
    shown: &str,
    source: &str,
    program: &ast::Program,
) -> Result<(), String> {
    let fail = |at, msg: &str| err_at(shown, source, at, msg);
    let first = program.hashbang.as_ref().map(|h| h.span);
    if let Some(span) = first.or(program.directives.first().map(|d| d.span)) {
        return fail(
            span.start,
            "a top-level statement that is not allowed: directive or hashbang",
        );
    }
    for statement in &program.body {
        if matches!(statement, Statement::ImportDeclaration(_))
            || top_function(statement).is_some()
            || top_var_decl(statement).is_some()
            || top_type_alias(statement)
                .is_some_and(|(a, _)| a.type_parameters.is_none() && !a.declare)
        {
            continue;
        }
        if let Some((iface, _)) = top_interface(statement) {
            if iface.declare || iface.type_parameters.is_some() {
                return fail(
                    iface.span.start,
                    "interface type parameters are not allowed",
                );
            }
            continue;
        }
        if let Statement::ExportDeclaration(export) = statement {
            return fail(
                export.span.start,
                "imported modules may export only functions, primitive constants, interfaces and type aliases",
            );
        }
        return err_at(
            shown,
            source,
            statement.span().start,
            format!(
                "a top-level statement that is not allowed in an imported module: {}",
                diag::kind(statement)
            ),
        );
    }
    Ok(())
}
