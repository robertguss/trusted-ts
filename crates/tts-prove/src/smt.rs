//! Z3 4.16.0 SMT-LIB2 solver discovery, IEEE-754/String prelude, pure SMT builders, and model parser (`contract.md` §10.2).

use std::collections::HashMap;
use std::env;
use std::fmt::Write;
use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const SMT_PRELUDE: &str = r#"(set-logic ALL)
(set-option :produce-models true)
(declare-datatypes ((SymNum 0)) (((mk-num (nkind Int) (nval Real)))))
(define-fun num-finite ((r Real)) SymNum (mk-num 0 r))
(define-fun num-nan () SymNum (mk-num 2 0.0))
(define-fun num-pinf () SymNum (mk-num 1 0.0))
(define-fun num-ninf () SymNum (mk-num (- 1) 0.0))
(define-fun num-truthy ((a SymNum)) Bool (and (not (= (nkind a) 2)) (or (not (= (nkind a) 0)) (not (= (nval a) 0.0)))))
(define-fun num-neg ((a SymNum)) SymNum (ite (= (nkind a) 2) num-nan (ite (= (nkind a) 1) num-ninf (ite (= (nkind a) (- 1)) num-pinf (mk-num 0 (- (nval a)))))))
(define-fun num-add ((a SymNum) (b SymNum)) SymNum
  (ite (or (= (nkind a) 2) (= (nkind b) 2) (and (= (nkind a) 1) (= (nkind b) (- 1))) (and (= (nkind a) (- 1)) (= (nkind b) 1))) num-nan
  (ite (or (= (nkind a) 1) (= (nkind b) 1)) num-pinf (ite (or (= (nkind a) (- 1)) (= (nkind b) (- 1))) num-ninf (mk-num 0 (+ (nval a) (nval b)))))))
(define-fun num-sub ((a SymNum) (b SymNum)) SymNum (num-add a (num-neg b)))
(define-fun num-sign ((a SymNum)) Int (ite (= (nkind a) 1) 1 (ite (= (nkind a) (- 1)) (- 1) (ite (> (nval a) 0.0) 1 (ite (< (nval a) 0.0) (- 1) 0)))))
(define-fun num-mul ((a SymNum) (b SymNum)) SymNum
  (ite (or (= (nkind a) 2) (= (nkind b) 2) (and (not (= (nkind a) 0)) (= (nkind b) 0) (= (nval b) 0.0)) (and (not (= (nkind b) 0)) (= (nkind a) 0) (= (nval a) 0.0))) num-nan
  (ite (or (not (= (nkind a) 0)) (not (= (nkind b) 0))) (ite (= (num-sign a) (num-sign b)) num-pinf num-ninf) (mk-num 0 (* (nval a) (nval b))))))
(define-fun num-div ((a SymNum) (b SymNum)) SymNum
  (ite (or (= (nkind a) 2) (= (nkind b) 2) (and (not (= (nkind a) 0)) (not (= (nkind b) 0)))) num-nan
  (ite (not (= (nkind a) 0)) (ite (>= (num-sign b) 0) a (num-neg a))
  (ite (not (= (nkind b) 0)) (mk-num 0 0.0)
  (ite (= (nval b) 0.0) (ite (= (nval a) 0.0) num-nan (ite (> (nval a) 0.0) num-pinf num-ninf)) (mk-num 0 (/ (nval a) (nval b))))))))
(define-fun num-eq ((a SymNum) (b SymNum)) Bool (and (not (= (nkind a) 2)) (not (= (nkind b) 2)) (= (nkind a) (nkind b)) (or (not (= (nkind a) 0)) (= (nval a) (nval b)))))
(define-fun num-lt ((a SymNum) (b SymNum)) Bool
  (and (not (= (nkind a) 2)) (not (= (nkind b) 2))
       (or (and (= (nkind a) (- 1)) (not (= (nkind b) (- 1)))) (and (= (nkind b) 1) (not (= (nkind a) 1))) (and (= (nkind a) 0) (= (nkind b) 0) (< (nval a) (nval b))))))
(define-fun num-le ((a SymNum) (b SymNum)) Bool (or (num-lt a b) (num-eq a b)))
(define-fun num-gt ((a SymNum) (b SymNum)) Bool (num-lt b a))
(define-fun num-ge ((a SymNum) (b SymNum)) Bool (num-le b a))
(define-fun is-valid-index ((a SymNum)) Bool (and (= (nkind a) 0) (>= (nval a) 0.0) (<= (nval a) 4294967294.0) (is_int (nval a))))
(define-fun num-is-int ((a SymNum)) Bool (and (= (nkind a) 0) (is_int (nval a))))
(define-fun num-is-finite ((a SymNum)) Bool (= (nkind a) 0))
(define-fun num-is-nan ((a SymNum)) Bool (= (nkind a) 2))
(define-fun num-is-safe-int ((a SymNum)) Bool (and (= (nkind a) 0) (is_int (nval a)) (<= (- 9007199254740991.0) (nval a)) (<= (nval a) 9007199254740991.0)))
(define-fun num-abs ((a SymNum)) SymNum (ite (= (nkind a) 2) num-nan (ite (not (= (nkind a) 0)) num-pinf (mk-num 0 (ite (>= (nval a) 0.0) (nval a) (- (nval a)))))))
(define-fun num-floor ((a SymNum)) SymNum (ite (not (= (nkind a) 0)) a (mk-num 0 (to_real (to_int (nval a))))))
(define-fun num-ceil ((a SymNum)) SymNum (ite (not (= (nkind a) 0)) a (mk-num 0 (- (to_real (to_int (- (nval a))))))))
(define-fun num-trunc ((a SymNum)) SymNum (ite (not (= (nkind a) 0)) a (ite (>= (nval a) 0.0) (mk-num 0 (to_real (to_int (nval a)))) (mk-num 0 (- (to_real (to_int (- (nval a)))))))))
(define-fun num-round ((a SymNum)) SymNum (ite (not (= (nkind a) 0)) a (mk-num 0 (to_real (to_int (+ (nval a) 0.5))))))
(define-fun num-min ((a SymNum) (b SymNum)) SymNum (ite (or (= (nkind a) 2) (= (nkind b) 2)) num-nan (ite (num-lt a b) a b)))
(define-fun num-max ((a SymNum) (b SymNum)) SymNum (ite (or (= (nkind a) 2) (= (nkind b) 2)) num-nan (ite (num-gt a b) a b)))
(define-fun num-rem1 ((a SymNum)) SymNum (ite (not (= (nkind a) 0)) num-nan (ite (is_int (nval a)) (num-finite 0.0) (ite (>= (nval a) 0.0) (mk-num 0 (- (nval a) (to_real (to_int (nval a))))) (mk-num 0 (- (to_real (to_int (- (nval a)))) (- (nval a))))))))
"#;

fn z3_candidates(
    exe_dir: Option<&Path>,
    toolchain_dir: Option<&std::ffi::OsStr>,
    home: Option<&Path>,
    path_dirs: &[PathBuf],
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(dir) = exe_dir {
        candidates.push(dir.join("toolchain/bin/z3"));
    }
    if let Some(dir) = toolchain_dir.filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(dir);
        candidates.push(dir.join("z3"));
        candidates.push(dir.join("bin/z3"));
    }
    if let Some(home) = home {
        candidates.push(home.join(".local/share/trusted-ts/toolchain/bin/z3"));
    }
    candidates.extend(path_dirs.iter().map(|dir| dir.join("z3")));
    if let Some(home) = home {
        candidates.push(home.join(".verus/verus-x86-linux/z3"));
    }
    candidates
}

pub fn find_z3() -> Result<(PathBuf, String), String> {
    if let Some(explicit) = env::var_os("TTS_Z3").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        let ver = probe_z3(&p)
            .ok_or_else(|| format!("TTS_Z3={} could not be executed as Z3", p.display()))?;
        return Ok((p, ver));
    }
    let current_exe = env::current_exe().ok();
    let path_dirs = env::var_os("PATH").map_or_else(Vec::new, |paths| {
        env::split_paths(&paths).collect::<Vec<_>>()
    });
    let candidates = z3_candidates(
        current_exe.as_deref().and_then(Path::parent),
        env::var_os("TTS_TOOLCHAIN_DIR").as_deref(),
        env::var_os("HOME").as_deref().map(Path::new),
        &path_dirs,
    );
    for candidate in candidates {
        if candidate.is_file()
            && let Some(ver) = probe_z3(&candidate)
        {
            return Ok((candidate, ver));
        }
    }
    Err(
        "z3 solver not found (set TTS_Z3, install a bundled toolchain or set TTS_TOOLCHAIN_DIR, add z3 to PATH, or install ~/.verus/verus-x86-linux/z3)"
            .to_string(),
    )
}

fn probe_z3(bin: &Path) -> Option<String> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub(crate) fn smt_int_lit(v: i64) -> String {
    if v < 0 {
        format!("(- {})", v.unsigned_abs())
    } else {
        v.to_string()
    }
}

pub(crate) fn parse_const_finite(s: &str) -> Option<f64> {
    if let Some(neg) = s
        .strip_prefix("(num-finite (- ")
        .and_then(|r| r.strip_suffix("))"))
    {
        return neg.parse::<f64>().ok().map(|v| -v);
    }
    let pos = s.strip_prefix("(num-finite ")?.strip_suffix(')')?;
    pos.parse::<f64>().ok()
}

pub(crate) fn const_f64(s: &str) -> Option<f64> {
    match s {
        "num-nan" => Some(f64::NAN),
        "num-pinf" => Some(f64::INFINITY),
        "num-ninf" => Some(f64::NEG_INFINITY),
        _ => parse_const_finite(s),
    }
}

pub(crate) fn smt_not(b: &str) -> String {
    if b == "true" {
        "false".to_string()
    } else if b == "false" {
        "true".to_string()
    } else if let Some(inner) = b.strip_prefix("(not ").and_then(|s| s.strip_suffix(')')) {
        inner.to_string()
    } else {
        format!("(not {b})")
    }
}

fn smt_join_bool(op: &str, ident: &str, absorb: &str, items: &[String]) -> String {
    let mut kept = Vec::new();
    for item in items {
        if item == absorb {
            return absorb.to_string();
        }
        if item != ident && !kept.contains(item) {
            kept.push(item.clone());
        }
    }
    match kept.as_slice() {
        [] => ident.to_string(),
        [only] => only.clone(),
        many => format!("({op} {})", many.join(" ")),
    }
}

pub(crate) fn smt_and_all(conds: &[String]) -> String {
    smt_join_bool("and", "true", "false", conds)
}

pub(crate) fn smt_or_all(disjuncts: &[String]) -> String {
    smt_join_bool("or", "false", "true", disjuncts)
}

pub(crate) fn push_conds(target: &mut Vec<String>, extra: &[String]) -> bool {
    for c in extra {
        if c == "false" {
            return false;
        }
        if c != "true" {
            if target.iter().any(|existing| existing == &smt_not(c)) {
                return false;
            }
            if !target.contains(c) {
                target.push(c.clone());
            }
        }
    }
    true
}

fn wrap_finite(sign_neg: bool, mag: &str) -> String {
    if sign_neg {
        format!("(num-finite (- {mag}))")
    } else {
        format!("(num-finite {mag})")
    }
}

pub fn smt_real_literal(n: f64) -> String {
    if n.is_nan() {
        return "num-nan".to_string();
    }
    if n.is_infinite() {
        return if n.is_sign_positive() {
            "num-pinf"
        } else {
            "num-ninf"
        }
        .to_string();
    }
    if n == 0.0 {
        return wrap_finite(n.is_sign_negative(), "0.0");
    }
    let abs = n.abs();
    let mag = if abs.fract() == 0.0 && abs <= 9_007_199_254_740_992.0 {
        format!("{}.0", abs as u64)
    } else {
        decimal_to_smt_real(&tts_engine::engine::number::format_f64(abs))
    };
    wrap_finite(n < 0.0, &mag)
}

fn decimal_to_smt_real(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let (mant, exp_val): (&str, i32) = lower
        .split_once('e')
        .map_or((lower.as_str(), 0), |(m, e)| (m, e.parse().unwrap_or(0)));
    let (int_part, frac_part) = mant.split_once('.').unwrap_or((mant, ""));
    let digits = format!("{int_part}{frac_part}");
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return "0.0".to_string();
    }
    let total_exp = exp_val - (frac_part.len() as i32);
    match total_exp.cmp(&0) {
        std::cmp::Ordering::Equal => format!("{trimmed}.0"),
        std::cmp::Ordering::Greater => format!("{trimmed}{}.0", "0".repeat(total_exp as usize)),
        std::cmp::Ordering::Less => {
            format!("(/ {trimmed}.0 1{}.0)", "0".repeat((-total_exp) as usize))
        }
    }
}

pub fn smt_string_literal(units: &[u16]) -> String {
    let mut out = String::from("\"");
    for ch in char::decode_utf16(units.iter().copied()) {
        match ch {
            Ok('"') => out.push_str("\"\""),
            Ok(c) if (' '..='~').contains(&c) && c != '\\' => out.push(c),
            Ok(c) => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            Err(surr) => {
                let _ = write!(out, "\\u{{{:x}}}", surr.unpaired_surrogate());
            }
        }
    }
    out.push('"');
    out
}

#[derive(Clone, Debug)]
pub enum SmtVal {
    Bool(bool),
    Int(i64),
    Real(f64),
    Str(String),
}

pub enum CheckResult {
    Unsat,
    Sat(HashMap<String, SmtVal>),
    Unknown(String),
}

pub fn run_z3_query(
    z3_bin: &Path,
    timeout_ms: u64,
    declarations_and_asserts: &str,
    model_vars: &[String],
) -> Result<CheckResult, String> {
    run_z3_oneshot(z3_bin, timeout_ms, declarations_and_asserts, model_vars)
}

fn spawn_z3_lines(z3_bin: &Path, timeout_ms: u64, script: &str) -> Result<Vec<String>, String> {
    let timeout_arg = format!("-T:{}", timeout_ms.div_ceil(1000).max(1));
    let mut child = Command::new(z3_bin)
        .args(["-in", "-smt2", &timeout_arg])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch z3: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for z3: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("(error"))
        .map(str::to_string)
        .collect())
}

pub(crate) fn run_z3_oneshot(
    z3_bin: &Path,
    timeout_ms: u64,
    declarations_and_asserts: &str,
    model_vars: &[String],
) -> Result<CheckResult, String> {
    let mut script =
        String::with_capacity(SMT_PRELUDE.len() + declarations_and_asserts.len() + 256);
    script.push_str(SMT_PRELUDE);
    script.push_str(declarations_and_asserts);
    script.push_str("\n(check-sat)\n");
    if !model_vars.is_empty() {
        let _ = writeln!(script, "(get-value ({}))", model_vars.join(" "));
    }
    let lines = spawn_z3_lines(z3_bin, timeout_ms, &script)?;
    let Some((first, rest)) = lines.split_first() else {
        return Ok(CheckResult::Unknown("empty z3 output".to_string()));
    };
    match first.as_str() {
        "unsat" => Ok(CheckResult::Unsat),
        "sat" => Ok(CheckResult::Sat(parse_get_value(&rest.join(" ")))),
        other => Ok(CheckResult::Unknown(other.to_string())),
    }
}

pub(crate) fn run_z3_batch_oneshot(
    z3_bin: &Path,
    timeout_ms: u64,
    declarations: &str,
    exprs: &[String],
) -> Result<Vec<String>, String> {
    if exprs.is_empty() {
        return Ok(Vec::new());
    }
    let per_q_ms = timeout_ms.min(2000);
    let mut script =
        String::with_capacity((SMT_PRELUDE.len() + declarations.len() + 128) * exprs.len());
    for (idx, e) in exprs.iter().enumerate() {
        if idx > 0 {
            script.push_str("\n(reset)\n");
        }
        script.push_str(SMT_PRELUDE);
        let _ = writeln!(script, "(set-option :timeout {per_q_ms})");
        script.push_str(declarations);
        let _ = writeln!(script, "\n(assert {e})\n(check-sat)");
    }
    spawn_z3_lines(z3_bin, timeout_ms, &script)
}

#[derive(Debug)]
enum Sexp {
    Atom(String),
    Str(String),
    List(Vec<Sexp>),
}

fn parse_sexp(input: &str) -> Vec<Sexp> {
    let bytes = input.as_bytes();
    let mut pos = 0;
    let mut out = Vec::new();
    while let Some(s) = parse_one(bytes, &mut pos) {
        out.push(s);
    }
    out
}

fn skip_ws(bytes: &[u8], pos: &mut usize) -> bool {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    *pos < bytes.len()
}

fn parse_one(bytes: &[u8], pos: &mut usize) -> Option<Sexp> {
    if !skip_ws(bytes, pos) {
        return None;
    }
    match bytes[*pos] {
        b'(' => {
            *pos += 1;
            let mut items = Vec::new();
            while skip_ws(bytes, pos) {
                if bytes[*pos] == b')' {
                    *pos += 1;
                    break;
                }
                let Some(child) = parse_one(bytes, pos) else {
                    break;
                };
                items.push(child);
            }
            Some(Sexp::List(items))
        }
        b'"' => {
            *pos += 1;
            let mut s = String::new();
            while *pos < bytes.len() {
                if bytes[*pos] == b'"' {
                    if bytes.get(*pos + 1) == Some(&b'"') {
                        s.push('"');
                        *pos += 2;
                        continue;
                    }
                    *pos += 1;
                    break;
                }
                if bytes[*pos] == b'\\'
                    && bytes.get(*pos + 1) == Some(&b'u')
                    && bytes.get(*pos + 2) == Some(&b'{')
                    && let Some(end_brace) = bytes[*pos + 3..].iter().position(|&c| c == b'}')
                {
                    let hex =
                        std::str::from_utf8(&bytes[*pos + 3..*pos + 3 + end_brace]).unwrap_or("0");
                    if let Ok(code) = u32::from_str_radix(hex, 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        s.push(ch);
                    }
                    *pos += 4 + end_brace;
                    continue;
                }
                let ch = std::str::from_utf8(&bytes[*pos..])
                    .ok()
                    .and_then(|r| r.chars().next())
                    .unwrap_or('?');
                s.push(ch);
                *pos += ch.len_utf8();
            }
            Some(Sexp::Str(s))
        }
        _ => {
            let start = *pos;
            while *pos < bytes.len()
                && !bytes[*pos].is_ascii_whitespace()
                && bytes[*pos] != b'('
                && bytes[*pos] != b')'
            {
                *pos += 1;
            }
            let atom = String::from_utf8_lossy(&bytes[start..*pos]).into_owned();
            Some(Sexp::Atom(atom))
        }
    }
}

fn sexp_as_f64(s: &Sexp) -> Option<f64> {
    match eval_sexp_val(s)? {
        SmtVal::Int(i) => Some(i as f64),
        SmtVal::Real(r) => Some(r),
        _ => None,
    }
}

fn eval_sexp_val(s: &Sexp) -> Option<SmtVal> {
    match s {
        Sexp::Str(st) => Some(SmtVal::Str(st.clone())),
        Sexp::Atom(a) => match a.as_str() {
            "true" => Some(SmtVal::Bool(true)),
            "false" => Some(SmtVal::Bool(false)),
            _ if !a.contains('.') && a.parse::<i64>().is_ok() => a.parse().ok().map(SmtVal::Int),
            _ => a.parse::<f64>().ok().map(SmtVal::Real),
        },
        Sexp::List(items) => match items.as_slice() {
            [Sexp::Atom(op), arg] if op == "-" => match eval_sexp_val(arg)? {
                SmtVal::Int(i) => Some(SmtVal::Int(-i)),
                SmtVal::Real(r) => Some(SmtVal::Real(-r)),
                _ => None,
            },
            [Sexp::Atom(op), num, den] if op == "/" => {
                Some(SmtVal::Real(sexp_as_f64(num)? / sexp_as_f64(den)?))
            }
            _ => None,
        },
    }
}

pub(crate) fn parse_get_value(raw: &str) -> HashMap<String, SmtVal> {
    let mut map = HashMap::new();
    for top in parse_sexp(raw) {
        if let Sexp::List(pairs) = top {
            for pair in pairs {
                if let Sexp::List(kv) = pair
                    && let [Sexp::Atom(var), val_sexp] = kv.as_slice()
                    && let Some(v) = eval_sexp_val(val_sexp)
                {
                    map.insert(var.clone(), v);
                }
            }
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::PathBuf;

    use super::z3_candidates;

    #[test]
    fn z3_candidates_follow_bundled_path_then_verus_order() {
        let exe = PathBuf::from("/exe");
        let tool = PathBuf::from("/tool");
        let home = PathBuf::from("/home");
        let paths = [PathBuf::from("/bin"), PathBuf::from("/usr/bin")];
        assert_eq!(
            z3_candidates(Some(&exe), Some(tool.as_os_str()), Some(&home), &paths),
            vec![
                PathBuf::from("/exe/toolchain/bin/z3"),
                PathBuf::from("/tool/z3"),
                PathBuf::from("/tool/bin/z3"),
                PathBuf::from("/home/.local/share/trusted-ts/toolchain/bin/z3"),
                PathBuf::from("/bin/z3"),
                PathBuf::from("/usr/bin/z3"),
                PathBuf::from("/home/.verus/verus-x86-linux/z3"),
            ]
        );
    }

    #[test]
    fn z3_candidates_omit_empty_toolchain_and_missing_optional_inputs() {
        assert_eq!(
            z3_candidates(None, Some(OsStr::new("")), None, &[]),
            Vec::<PathBuf>::new()
        );
        assert_eq!(
            z3_candidates(None, None, None, &[PathBuf::from("/z")]),
            vec![PathBuf::from("/z/z3")]
        );
    }
}
