//! Strict TypeScript entry and module-graph compiler (`contract/contract.md` §2).

pub mod bundle;
mod check;
pub mod check_diag;
mod diag;
mod emit;
mod generics;
mod hints;
pub mod loop_meta;
pub mod meta;
mod parse;
mod test_entry;
mod toolchain;
mod typecheck;

pub use check::message;
pub use hints::{print_refusal, refusal_hint};
pub use parse::{
    Refusal, compile, compile_eval_with_meta, compile_file, compile_file_with_meta,
    metadata_with_generated_caps, subset_refusals,
};
pub use test_entry::compile_test_file;
pub use toolchain::{TSC_FLAGS, typecheck_files};
pub use typecheck::typecheck_source;
