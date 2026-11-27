//! Strict TypeScript entry and module-graph compiler (`contract/contract.md` §2).

pub mod bundle;
mod check;
pub mod check_diag;
mod diag;
mod emit;
pub mod loop_meta;
pub mod meta;
mod parse;

pub use check::message;
pub use parse::{
    Refusal, TSC_FLAGS, compile, compile_file, compile_file_with_meta, compile_test_file, find_tsc,
    typecheck_files,
};
