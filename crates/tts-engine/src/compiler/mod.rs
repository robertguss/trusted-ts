//! Strict TypeScript entry and module-graph compiler (`contract/contract.md` §2).

mod allow;
pub mod bundle;
pub mod check_diag;
mod cps;
mod cps_caps;
mod emit;
mod emit_expr;
mod emit_hof;
mod emit_ops;
mod emit_sort;
mod emit_try;
pub mod loop_meta;
pub mod message;
pub mod meta;
mod meta_taint;
mod meta_taint_expr;
mod parse;
mod start_const;

use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use oxc_allocator::Allocator;
use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;

use self::bundle::{line_col, load_graph};

#[derive(Debug)]
pub struct Refusal {
    pub line: usize,
    pub column: usize,
    pub message: String,
}

pub fn compile(source: &str, names: &mut Names) -> Result<Program, Refusal> {
    parse::parse_in_memory(source, names).map_err(|refused| {
        let (line, col) = line_col(source, refused.at);
        Refusal {
            line: line as usize,
            column: col as usize,
            message: refused.what,
        }
    })
}

pub const TSC_FLAGS: [&str; 12] = [
    "--noEmit",
    "--strict",
    "--noUncheckedIndexedAccess",
    "--exactOptionalPropertyTypes",
    "--erasableSyntaxOnly",
    "--allowImportingTsExtensions",
    "--types",
    "",
    "--target",
    "esnext",
    "--module",
    "nodenext",
];

pub fn find_tsc() -> PathBuf {
    let beside = env::current_exe().ok();
    let starts = [env::current_dir().ok(), beside];
    let found = starts
        .iter()
        .flatten()
        .flat_map(|start| start.ancestors())
        .map(|folder| folder.join("node_modules/.bin/tsc"));
    found
        .into_iter()
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| PathBuf::from("tsc"))
}

pub fn typecheck_files<P: AsRef<OsStr>>(files: &[P]) -> bool {
    match Command::new(find_tsc())
        .args(TSC_FLAGS)
        .args(files)
        .status()
    {
        Ok(status) => status.success(),
        Err(error) => {
            eprintln!("tsc could not be run: {error}");
            false
        }
    }
}

pub fn compile_file(path: &Path, names: &mut Names) -> Result<Program, String> {
    let allocator = Allocator::default();
    let modules = load_graph(path, &allocator)?;
    parse::translate_modules(&modules, names)
}

pub fn compile_test_file(
    path: &Path,
    names: &mut Names,
) -> Result<(Program, Vec<(String, u32)>), String> {
    let allocator = Allocator::default();
    let modules = load_graph(path, &allocator)?;
    parse::translate_test_modules(&modules, names)
}

pub fn compile_file_with_meta(
    path: &Path,
    names: &mut Names,
) -> Result<(Program, meta::ProgramMeta), String> {
    let allocator = Allocator::default();
    let modules = load_graph(path, &allocator)?;
    let mut ignored = None;
    parse::translate_modules_full(&modules, names, &mut ignored, true).map(|(p, m)| (p, m.unwrap()))
}
