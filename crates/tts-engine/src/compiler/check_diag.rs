//! Machine-readable `tts check --json` diagnostic collector and JSON formatter (`contract/contract.md` §1, §9).

use std::ffi::OsString;
use std::fmt::Write;
use std::fs;
use std::path::Path;

use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;

use super::bundle::{display_path_from, lexical_normalize};
use super::hints::refusal_hint;
use super::meta::ProgramMeta;
use super::parse::{EntryMode, compile_path_inner, subset_refusals, subset_refusals_with_virtual};
use super::typecheck;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CheckDiagnostic {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub source: &'static str,
    pub code: String,
    pub message: String,
    pub hint: Option<String>,
}

impl CheckDiagnostic {
    fn new(file: String, line: u32, col: u32, source: &'static str, code: &str, msg: &str) -> Self {
        Self {
            file,
            line,
            col,
            source,
            code: code.to_string(),
            message: msg.trim().to_string(),
            hint: (source == "tts")
                .then(|| refusal_hint(msg.trim()).map(str::to_string))
                .flatten(),
        }
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn normalize_diag_file(raw: &str) -> String {
    if raw.is_empty() {
        String::new()
    } else {
        display_path_from(Path::new(raw), None).replace('\\', "/")
    }
}

fn parse_tts_refusal(err: &str, fallback_path: &Path) -> CheckDiagnostic {
    if let Some((file, line, col, body)) = super::hints::split_location(err) {
        return CheckDiagnostic::new(normalize_diag_file(file), line, col, "tts", "refused", body);
    }
    CheckDiagnostic::new(
        display_path_from(fallback_path, None).replace('\\', "/"),
        0,
        0,
        "tts",
        "refused",
        err,
    )
}

pub fn format_check_json(diagnostics: &[CheckDiagnostic]) -> String {
    let mut out = String::with_capacity(64 + diagnostics.len() * 128);
    let _ = write!(out, "{{\"ok\":{},\"diagnostics\":[", diagnostics.is_empty());
    for (idx, d) in diagnostics.iter().enumerate() {
        out.push_str(if idx > 0 {
            ",{\"source\":"
        } else {
            "{\"source\":"
        });
        push_json_str(&mut out, d.source);
        out.push_str(",\"file\":");
        push_json_str(&mut out, &d.file);
        let _ = write!(out, ",\"line\":{},\"col\":{},\"code\":", d.line, d.col);
        push_json_str(&mut out, &d.code);
        out.push_str(",\"message\":");
        push_json_str(&mut out, &d.message);
        if let Some(hint) = &d.hint {
            out.push_str(",\"hint\":");
            push_json_str(&mut out, hint);
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

pub fn check_files_json(files: &[OsString]) -> Result<(bool, String), String> {
    for file in files {
        let path = Path::new(file);
        match fs::metadata(path) {
            Ok(meta) if meta.is_file() => {
                if let Err(e) = fs::File::open(path) {
                    return Err(format!("{}: {e}", path.display()));
                }
            }
            Ok(_) => return Err(format!("{}: not a regular file", path.display())),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }

    let mut diagnostics = typecheck::diagnostics(files)
        .into_iter()
        .map(|d| {
            CheckDiagnostic::new(
                d.file,
                d.line,
                d.col,
                "tsc",
                &format!("TS{}", d.code),
                &d.message,
            )
        })
        .collect::<Vec<_>>();

    for file in files {
        let path = Path::new(file);
        diagnostics.extend(
            subset_refusals(path)
                .iter()
                .map(|error| parse_tts_refusal(error, path)),
        );
    }

    diagnostics.sort();
    diagnostics.dedup();
    let ok = diagnostics.is_empty();
    let json = format_check_json(&diagnostics);
    Ok((ok, json))
}

pub fn check_and_compile_in_memory(
    path: &Path,
    virtual_source: Option<&str>,
    names: &mut Names,
) -> (Vec<CheckDiagnostic>, Result<(Program, ProgramMeta), String>) {
    let norm = lexical_normalize(path);
    let vmod = virtual_source.map(|src| (norm.as_path(), src));
    let mut diagnostics = typecheck::diagnostics_in_memory(path, vmod)
        .into_iter()
        .map(|d| {
            CheckDiagnostic::new(
                d.file,
                d.line,
                d.col,
                "tsc",
                &format!("TS{}", d.code),
                &d.message,
            )
        })
        .collect::<Vec<_>>();
    diagnostics.extend(
        subset_refusals_with_virtual(path, vmod)
            .iter()
            .map(|error| parse_tts_refusal(error, path)),
    );
    diagnostics.sort();
    diagnostics.dedup();
    let compiled = compile_path_inner(path, names, true, EntryMode::Actor, vmod)
        .map(|o| (o.program, o.meta.expect("actor metadata requested")));
    (diagnostics, compiled)
}
