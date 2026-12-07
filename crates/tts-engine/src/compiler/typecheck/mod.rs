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

use super::bundle::{LoadError, display_path_from, load_type_graph};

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
            // Compilation reports subset-only refusals separately, with their own exit status.
            Err(LoadError::Subset(_)) => {}
        }
    }
    diagnostics.retain(|d| seen.insert((d.file.clone(), d.line, d.col, d.code, d.message.clone())));
    diagnostics
}
