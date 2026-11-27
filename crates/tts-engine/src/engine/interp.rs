//! Top-level bytecode interpreter loop (`contract/contract.md` §3).

pub use super::machine::{Machine, Step};
use tts_kernel::End;
use tts_kernel::bytecode::{Op, Program};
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
        loop {
            if *fuel <= 0 {
                return Ok(None);
            }
            *fuel -= 1;
            let op = self.fetch_op(program);
            if op == Op::Throw {
                let thrown = self.pop();
                self.unwind(program, thrown)?;
                continue;
            }
            let step = match op {
                Op::Builtin(builtin, argc) => self
                    .builtin(program, names, builtin, argc, fuel)
                    .map(|out| {
                        self.push(out);
                        None
                    }),
                other => self.step_core_op(other, program, fuel),
            };
            match step {
                Ok(Some(value)) => return Ok(Some(value)),
                Ok(None) => {}
                Err(End::Error) => self.handle_runtime_error(program)?,
                Err(end) => return Err(end),
            }
        }
    }
}
