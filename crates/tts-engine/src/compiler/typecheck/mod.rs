mod builtins;
mod env;
mod expr;
mod narrow;
mod operand_check;
mod stmt;
mod ty;

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::Path;

use oxc_allocator::Allocator;

use super::bundle::{LoadError, display_path_from, load_type_graph, load_type_graph_virtual};

pub(super) use env::Diagnostic;

pub(super) fn diagnostics<P: AsRef<OsStr>>(files: &[P]) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut seen = BTreeSet::new();
    for file in files {
        let path = Path::new(file.as_ref());
        let allocator = Allocator::default();
        match load_type_graph(path, &allocator) {
            Ok(modules) => diagnostics.extend(stmt::check_modules(&modules)),
            Err(LoadError::Type {
                file,
                line,
                col,
                code,
                message,
            }) => diagnostics.push(Diagnostic {
                file: display_path_from(Path::new(&file), None),
                line,
                col,
                code,
                message,
            }),
            Err(LoadError::Subset(_)) => {}
        }
    }
    diagnostics.retain(|d| seen.insert((d.file.clone(), d.line, d.col, d.code, d.message.clone())));
    diagnostics
}

pub(super) fn diagnostics_in_memory(
    path: &Path,
    virtual_module: Option<(&Path, &str)>,
) -> Vec<Diagnostic> {
    let allocator = Allocator::default();
    let mut diagnostics = match load_type_graph_virtual(path, &allocator, virtual_module) {
        Ok(modules) => stmt::check_modules(&modules),
        Err(LoadError::Type {
            file,
            line,
            col,
            code,
            message,
        }) => vec![Diagnostic {
            file: display_path_from(Path::new(&file), None),
            line,
            col,
            code,
            message,
        }],
        Err(LoadError::Subset(_)) => Vec::new(),
    };
    let mut seen = BTreeSet::new();
    diagnostics.retain(|d| seen.insert((d.file.clone(), d.line, d.col, d.code, d.message.clone())));
    diagnostics
}

pub fn typecheck_source(source: &str) -> Vec<String> {
    if super::diag::nesting(source).is_err() {
        return Vec::new();
    }
    let allocator = Allocator::default();
    let parsed = oxc_parser::Parser::new(
        &allocator,
        source,
        oxc_span::SourceType::ts().with_module(true),
    )
    .parse();
    if let Some(error) = parsed.diagnostics.errors().next() {
        let at = error.labels.first().map_or(0, |label| label.offset());
        let (line, col) = super::diag::line_col(source, at);
        return vec![format!(
            "<eval>({line},{col}): error TS1005: {}",
            error.message
        )];
    }
    if parsed
        .program
        .body
        .iter()
        .any(|stmt| matches!(stmt, oxc_ast::ast::Statement::ImportDeclaration(_)))
    {
        return Vec::new();
    }
    let module = super::bundle::Module {
        shown: "<eval>".to_string(),
        source,
        program: parsed.program,
        imports: Vec::new(),
        is_entry: true,
    };
    let mut seen = BTreeSet::new();
    stmt::check_modules(&[module])
        .into_iter()
        .filter(|d| seen.insert((d.file.clone(), d.line, d.col, d.code, d.message.clone())))
        .map(|d| {
            format!(
                "{}({},{}): error TS{}: {}",
                d.file, d.line, d.col, d.code, d.message
            )
        })
        .collect()
}
