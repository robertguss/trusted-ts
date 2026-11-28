//! Static validation, message schema, CPS capabilities, constant state, and taint analysis.

pub(super) mod allow;
pub(super) mod cps_caps;
pub mod message;
pub(super) mod meta_taint;
pub(super) mod regex_validate;
pub(super) mod start_const;
pub(super) mod taint_types;
