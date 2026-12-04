//! Symbolic execution dispatch for `Op::NewMap`, `Op::Length`, `Op::Size`, and `Builtin` operations (`contract.md` §10.2).

mod ext;
mod helpers;
pub(crate) mod obj_sym;
mod operations;
mod s12;
mod s15;
mod s20;
mod s22;

pub(crate) use ext::{step_length, step_prop_or_metric, step_size};
pub(crate) use operations::{step_builtin, step_new_map};
