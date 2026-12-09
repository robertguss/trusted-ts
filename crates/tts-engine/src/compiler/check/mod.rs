//! Static validation, message schema, CPS capabilities, constant state, and taint analysis.

pub(super) mod allow;
pub(super) mod async_helpers;
pub(super) mod cps_caps;
pub(super) mod eval_caps;
pub(super) mod index_check;
pub mod message;
pub(super) mod meta_taint;
pub(super) mod start_const;
pub(super) mod taint_types;
