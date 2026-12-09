//! Content-addressed proof cache and `--emit-test` counterexample generation (`contract/contract.md` §10.2).

pub(crate) mod emit_test;
mod entries;

pub use self::entries::ProveOptions;
pub(crate) use self::entries::{
    JsonActorEntry, emit_human_report, format_prove_json, out_kv_str, prove_manifest_actors,
    prove_one_actor, push_json_str,
};
