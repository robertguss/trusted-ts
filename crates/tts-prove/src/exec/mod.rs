//! Path-forking symbolic interpreter over all 41 `tts-kernel` bytecode opcodes (`contract.md` §10.2).

mod evaluator;
mod loop_hints;
mod loop_inv;
mod mod_set;

pub(crate) use evaluator::{explore_fn, synthesize_candidates_for_unwind};
