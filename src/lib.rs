//! Workspace facade re-exporting `tts-engine` and `tts-prove` (`contract/contract.md` §1).

pub use tts_engine::{compiler, engine, runtime, sim, test_runner};
pub use tts_prove as prove;
