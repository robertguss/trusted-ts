use std::ffi::OsStr;

pub const TSC_FLAGS: [&str; 12] = [
    "--noEmit",
    "--strict",
    "--noUncheckedIndexedAccess",
    "--exactOptionalPropertyTypes",
    "--erasableSyntaxOnly",
    "--allowImportingTsExtensions",
    "--types",
    "",
    "--target",
    "esnext",
    "--module",
    "nodenext",
];

pub fn typecheck_files<P: AsRef<OsStr>>(files: &[P]) -> bool {
    let diagnostics = super::typecheck::diagnostics(files);
    for diagnostic in &diagnostics {
        eprintln!(
            "{}({},{}): error TS{}: {}",
            diagnostic.file, diagnostic.line, diagnostic.col, diagnostic.code, diagnostic.message
        );
    }
    diagnostics.is_empty()
}
