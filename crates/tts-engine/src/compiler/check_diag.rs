//! Machine-readable `tts check --json` diagnostic collector and JSON formatter (`contract/contract.md` §1, §9).

use std::ffi::OsString;
use std::fmt::Write;
use std::fs;
use std::path::Path;
use std::process::Command;

use tts_kernel::names::Names;

use super::bundle::display_path_from;
use super::hints::refusal_hint;
use super::parse::{TSC_FLAGS, compile_file, compile_test_file, find_tsc};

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

fn parse_tsc_line(line: &str) -> Option<CheckDiagnostic> {
    let trimmed = line.trim_end_matches('\r');
    if trimmed.is_empty() || trimmed.starts_with(' ') || trimmed.starts_with('\t') {
        return None;
    }
    if let Some((loc_part, rest)) = trimmed.split_once("): error ")
        && let Some((raw_file, coords)) = loc_part.rsplit_once('(')
        && let Some((l_str, c_str)) = coords.split_once(',')
        && let (Ok(l), Ok(c)) = (l_str.parse::<u32>(), c_str.parse::<u32>())
        && let Some((code, msg)) = rest.split_once(": ")
        && code.starts_with("TS")
    {
        return Some(CheckDiagnostic::new(
            normalize_diag_file(raw_file),
            l,
            c,
            "tsc",
            code,
            msg,
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("error ")
        && let Some((code, msg)) = rest.split_once(": ")
        && code.starts_with("TS")
    {
        return Some(CheckDiagnostic::new(String::new(), 0, 0, "tsc", code, msg));
    }
    None
}

fn parse_tts_refusal(err: &str, fallback_path: &Path) -> CheckDiagnostic {
    let bytes = err.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] != b':' {
            continue;
        }
        let after_first = &err[i + 1..];
        let l_len = after_first.bytes().take_while(u8::is_ascii_digit).count();
        if l_len == 0 || after_first.as_bytes().get(l_len) != Some(&b':') {
            continue;
        }
        let after_second = &after_first[l_len + 1..];
        let c_len = after_second.bytes().take_while(u8::is_ascii_digit).count();
        if c_len == 0 || !after_second[c_len..].starts_with(": ") {
            continue;
        }
        if let (Ok(line), Ok(col)) = (
            after_first[..l_len].parse::<u32>(),
            after_second[..c_len].parse::<u32>(),
        ) {
            return CheckDiagnostic::new(
                normalize_diag_file(&err[..i]),
                line,
                col,
                "tts",
                "refused",
                &after_second[c_len + 2..],
            );
        }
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

    let tsc_out = Command::new(find_tsc())
        .args(TSC_FLAGS)
        .arg("--pretty")
        .arg("false")
        .args(files)
        .output()
        .map_err(|e| format!("tsc could not be run: {e}"))?;

    let mut diagnostics: Vec<CheckDiagnostic> = Vec::new();
    let combined_tsc = format!(
        "{}\n{}",
        String::from_utf8_lossy(&tsc_out.stdout),
        String::from_utf8_lossy(&tsc_out.stderr)
    );
    for line in combined_tsc.lines() {
        if let Some(diag) = parse_tsc_line(line) {
            diagnostics.push(diag);
        }
    }
    if !tsc_out.status.success() && diagnostics.is_empty() {
        let fallback_file = files
            .first()
            .map_or_else(String::new, |f| display_path_from(Path::new(f), None));
        diagnostics.push(CheckDiagnostic::new(
            fallback_file.replace('\\', "/"),
            0,
            0,
            "tsc",
            "TS0000",
            &combined_tsc,
        ));
    }

    for file in files {
        let path = Path::new(file);
        let is_test = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".test.ts"));
        let err_opt = if is_test {
            compile_test_file(path, &mut Names::default()).err()
        } else {
            compile_file(path, &mut Names::default()).err()
        };
        if let Some(err_str) = err_opt {
            diagnostics.push(parse_tts_refusal(&err_str, path));
        }
    }

    diagnostics.sort();
    diagnostics.dedup();
    let ok = diagnostics.is_empty();
    let json = format_check_json(&diagnostics);
    Ok((ok, json))
}
