use std::path::Path;

use oxc_ast::ast::Function;
use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;

use super::diag::{Allowed, refuse};
use super::parse::{EntryMode, TranslatedModules, compile_path_inner};

pub fn compile_test_file(
    path: &Path,
    names: &mut Names,
) -> Result<(Program, Vec<(String, u32)>), String> {
    compile_path_inner(path, names, false, EntryMode::Test, None).map(|o| (o.program, o.test_fns))
}

pub(super) fn validate(function: &Function<'_>) -> Allowed<()> {
    if !function.params.items.is_empty() || function.params.rest.is_some() {
        return refuse(
            function.params.span,
            "test functions must take zero parameters",
        );
    }
    if function.r#async {
        super::check::cps_caps::check_async_shape(function)?;
        if let Some(annotation) = &function.return_type
            && super::check::cps_caps::promise_inner(&annotation.type_annotation).is_none()
        {
            return refuse(
                annotation.span,
                "return type of async test must be Promise<T>",
            );
        }
    }
    Ok(())
}

pub(super) fn finish(program: Program, test_fns: Vec<(String, u32)>) -> TranslatedModules {
    debug_assert!(
        program
            .functions
            .iter()
            .all(|f| program.verify_function_stack(f))
    );
    TranslatedModules {
        program,
        meta: None,
        test_fns,
    }
}
