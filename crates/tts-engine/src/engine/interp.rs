//! Top-level bytecode interpreter loop (`contract/contract.md` §3).

pub use super::machine::{Machine, Step};
use tts_kernel::End;
use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;
use tts_kernel::value::Value;

impl Machine {
    pub fn run(&mut self, program: &Program, fuel: &mut i64) -> Step {
        let names = Names::default();
        self.run_with_names(program, &names, fuel)
    }

    pub fn run_with_names(&mut self, program: &Program, names: &Names, fuel: &mut i64) -> Step {
        match self.execute(program, names, fuel) {
            Ok(Some(value)) => {
                self.clear_last_loc();
                Step::Returned(value)
            }
            Ok(None) => Step::Paused,
            Err(end) => {
                self.reset_turn_caches();
                Step::Ended(end)
            }
        }
    }

    fn execute(
        &mut self,
        program: &Program,
        names: &Names,
        fuel: &mut i64,
    ) -> Result<Option<Value>, End> {
        self.execute_loop(program, fuel, |machine, builtin, argc, fuel| {
            machine.builtin(program, names, builtin, argc, fuel)
        })
    }
}
