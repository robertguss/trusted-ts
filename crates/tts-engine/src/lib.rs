//! Strict TypeScript compiler, region-isolated bytecode VM, line-protocol runtime, and simulator (`contract/contract.md` §1).

pub mod compiler;
pub mod engine;
pub mod runtime;
pub mod sim;
pub mod test_runner;
