mod session;
mod taint;
mod types;

use tts_engine::compiler::{compile_eval_with_meta, typecheck_source};
use tts_kernel::names::Names;

pub use self::session::{CompiledEval, Session, Step, format_step_json};
pub use self::taint::check_taint;
pub use self::types::{
    DEFAULT_ALLOC_LIMIT, DEFAULT_CAP_BYTES, DEFAULT_DEPTH_LIMIT, DEFAULT_FUEL_LIMIT,
    DEFAULT_JSON_DEPTH, EvalError, EvalErrorCode, EvalOptions, EvalResult, TaintPolicy,
    TaintViolation, format_eval_outcome, json_quote, parse_options_json,
};

#[derive(Clone, Copy, Debug, Default)]
pub struct Vm;

impl Vm {
    pub fn new() -> Self {
        Self
    }

    pub fn compile(&self, source: &str, opts: &EvalOptions) -> Result<CompiledEval, EvalError> {
        if opts.typecheck {
            let diagnostics = typecheck_source(source);
            if !diagnostics.is_empty() {
                return Err(EvalError {
                    code: EvalErrorCode::Typecheck,
                    message: diagnostics.join("\n"),
                    fuel_used: 0,
                    peak_bytes: 0,
                });
            }
        }
        let mut names = Names::default();
        let (program, meta) =
            compile_eval_with_meta(source, &mut names).map_err(|message| EvalError {
                code: EvalErrorCode::Refusal,
                message,
                fuel_used: 0,
                peak_bytes: 0,
            })?;
        let violations = check_taint(&meta, &opts.taint_policy);
        if !violations.is_empty() {
            let summary = violations
                .iter()
                .map(|v| {
                    format!(
                        "{}:{}:{}: label '{}' cannot cross sink '{}'",
                        v.file, v.line, v.col, v.label, v.sink
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            return Err(EvalError {
                code: EvalErrorCode::Taint,
                message: summary,
                fuel_used: 0,
                peak_bytes: 0,
            });
        }
        Ok(CompiledEval::from_parts(program, names, meta, opts.clone()))
    }

    pub fn eval(
        &self,
        source: &str,
        input_json: &str,
        opts: &EvalOptions,
    ) -> Result<EvalResult, EvalError> {
        let compiled = self.compile(source, opts)?;
        self.eval_compiled(&compiled, input_json)
    }

    pub fn eval_compiled(
        &self,
        compiled: &CompiledEval,
        input_json: &str,
    ) -> Result<EvalResult, EvalError> {
        let mut session = compiled.session();
        match session.start(input_json) {
            Step::Returned(result) => Ok(result),
            Step::Ended(err) => Err(err),
            Step::Call { cap, .. } => Err(EvalError {
                code: EvalErrorCode::Unsupported,
                message: format!("async capability call '{cap}' requires a host tool driver"),
                fuel_used: session.fuel_used(),
                peak_bytes: session.peak_bytes(),
            }),
        }
    }
}
