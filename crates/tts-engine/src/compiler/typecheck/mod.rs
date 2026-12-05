mod builtins;
mod env;
mod expr;
mod narrow;
mod stmt;
mod ty;

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::Path;

use oxc_allocator::Allocator;

use super::bundle::{display_path_from, load_type_graph};

pub(super) use env::Diagnostic;

pub(super) fn diagnostics<P: AsRef<OsStr>>(files: &[P]) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut seen = BTreeSet::new();
    for file in files {
        let path = Path::new(file.as_ref());
        let allocator = Allocator::default();
        match load_type_graph(path, &allocator) {
            Ok(modules) => diagnostics.extend(stmt::check_modules(&modules)),
            Err(error) => diagnostics.push(load_error(path, error)),
        }
    }
    diagnostics.retain(|d| seen.insert((d.file.clone(), d.line, d.col, d.code, d.message.clone())));
    diagnostics
}

fn load_error(path: &Path, error: String) -> Diagnostic {
    if let Some((location, message)) = error.split_once(": ") {
        let mut parts = location.rsplitn(3, ':');
        if let (Some(col), Some(line), Some(file)) = (parts.next(), parts.next(), parts.next())
            && let (Ok(line), Ok(col)) = (line.parse(), col.parse())
        {
            let code = if message.starts_with("cannot load imported module ") {
                2307
            } else {
                1005
            };
            return Diagnostic {
                file: display_path_from(Path::new(file), None),
                line,
                col,
                code,
                message: message.to_owned(),
            };
        }
    }
    Diagnostic {
        file: display_path_from(path, None),
        line: 0,
        col: 0,
        code: 1005,
        message: error,
    }
}
