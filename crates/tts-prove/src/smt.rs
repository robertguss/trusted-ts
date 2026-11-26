//! Z3 4.16.0 SMT-LIB2 solver discovery, IEEE-754/String prelude, and model parser (`contract.md` §10.2).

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
(define-fun num-truthy ((a SymNum)) Bool
  (and (not (= (nkind a) 2))
       (or (not (= (nkind a) 0)) (not (= (nval a) 0.0)))))
(define-fun num-neg ((a SymNum)) SymNum
  (ite (= (nkind a) 2) num-nan
  (ite (= (nkind a) 1) num-ninf
  (ite (= (nkind a) (- 1)) num-pinf
       (mk-num 0 (- (nval a)))))))
(define-fun num-add ((a SymNum) (b SymNum)) SymNum
  (ite (or (= (nkind a) 2) (= (nkind b) 2)) num-nan
  (ite (or (and (= (nkind a) 1) (= (nkind b) (- 1)))
           (and (= (nkind a) (- 1)) (= (nkind b) 1))) num-nan
  (ite (or (= (nkind a) 1) (= (nkind b) 1)) num-pinf
  (ite (or (= (nkind a) (- 1)) (= (nkind b) (- 1))) num-ninf
       (mk-num 0 (+ (nval a) (nval b))))))))
(define-fun num-sub ((a SymNum) (b SymNum)) SymNum
  (num-add a (num-neg b)))
(define-fun num-sign ((a SymNum)) Int
  (ite (= (nkind a) 1) 1
  (ite (= (nkind a) (- 1)) (- 1)
  (ite (> (nval a) 0.0) 1
  (ite (< (nval a) 0.0) (- 1) 0)))))
(define-fun num-mul ((a SymNum) (b SymNum)) SymNum
  (ite (or (= (nkind a) 2) (= (nkind b) 2)) num-nan
  (ite (or (and (not (= (nkind a) 0)) (= (nkind b) 0) (= (nval b) 0.0))
           (and (not (= (nkind b) 0)) (= (nkind a) 0) (= (nval a) 0.0))) num-nan
  (ite (or (not (= (nkind a) 0)) (not (= (nkind b) 0)))
       (ite (= (num-sign a) (num-sign b)) num-pinf num-ninf)
       (mk-num 0 (* (nval a) (nval b)))))))
(define-fun num-div ((a SymNum) (b SymNum)) SymNum
  (ite (or (= (nkind a) 2) (= (nkind b) 2)) num-nan
  (ite (and (not (= (nkind a) 0)) (not (= (nkind b) 0))) num-nan
  (ite (not (= (nkind a) 0))
       (ite (>= (num-sign b) 0) a (num-neg a))
  (ite (not (= (nkind b) 0)) (mk-num 0 0.0)
  (ite (= (nval b) 0.0)
       (ite (= (nval a) 0.0) num-nan
       (ite (> (nval a) 0.0) num-pinf num-ninf))
       (mk-num 0 (/ (nval a) (nval b)))))))))
(define-fun num-eq ((a SymNum) (b SymNum)) Bool
  (and (not (= (nkind a) 2))
       (not (= (nkind b) 2))
       (= (nkind a) (nkind b))
       (or (not (= (nkind a) 0)) (= (nval a) (nval b)))))
(define-fun num-lt ((a SymNum) (b SymNum)) Bool
  (and (not (= (nkind a) 2))
       (not (= (nkind b) 2))
       (or (and (= (nkind a) (- 1)) (not (= (nkind b) (- 1))))
           (and (= (nkind b) 1) (not (= (nkind a) 1)))
           (and (= (nkind a) 0) (= (nkind b) 0) (< (nval a) (nval b))))))
(define-fun num-le ((a SymNum) (b SymNum)) Bool
  (or (num-lt a b) (num-eq a b)))
(define-fun num-gt ((a SymNum) (b SymNum)) Bool
  (num-lt b a))
(define-fun num-ge ((a SymNum) (b SymNum)) Bool
  (num-le b a))
(define-fun is-valid-index ((a SymNum)) Bool
  (and (= (nkind a) 0)
       (>= (nval a) 0.0)
       (<= (nval a) 4294967294.0)
       (is_int (nval a))))
(define-fun num-is-int ((a SymNum)) Bool
  (and (= (nkind a) 0) (is_int (nval a))))
(define-fun num-is-finite ((a SymNum)) Bool
  (= (nkind a) 0))
(define-fun num-is-nan ((a SymNum)) Bool
  (= (nkind a) 2))
(define-fun num-is-safe-int ((a SymNum)) Bool
  (and (= (nkind a) 0)
       (is_int (nval a))
       (<= (- 9007199254740991.0) (nval a))
       (<= (nval a) 9007199254740991.0)))
(define-fun num-abs ((a SymNum)) SymNum
  (ite (= (nkind a) 2) num-nan
  (ite (not (= (nkind a) 0)) num-pinf
       (mk-num 0 (ite (>= (nval a) 0.0) (nval a) (- (nval a)))))))
(define-fun num-floor ((a SymNum)) SymNum
  (ite (not (= (nkind a) 0)) a
       (mk-num 0 (to_real (to_int (nval a))))))
(define-fun num-ceil ((a SymNum)) SymNum
  (ite (not (= (nkind a) 0)) a
       (mk-num 0 (- (to_real (to_int (- (nval a))))))))
(define-fun num-trunc ((a SymNum)) SymNum
  (ite (not (= (nkind a) 0)) a
  (ite (>= (nval a) 0.0)
       (mk-num 0 (to_real (to_int (nval a))))
       (mk-num 0 (- (to_real (to_int (- (nval a)))))))))
(define-fun num-round ((a SymNum)) SymNum
  (ite (not (= (nkind a) 0)) a
       (mk-num 0 (to_real (to_int (+ (nval a) 0.5))))))
(define-fun num-min ((a SymNum) (b SymNum)) SymNum
  (ite (or (= (nkind a) 2) (= (nkind b) 2)) num-nan
  (ite (num-lt a b) a b)))
(define-fun num-max ((a SymNum) (b SymNum)) SymNum
  (ite (or (= (nkind a) 2) (= (nkind b) 2)) num-nan
  (ite (num-gt a b) a b)))
(define-fun num-rem1 ((a SymNum)) SymNum
  (ite (not (= (nkind a) 0)) num-nan
  (ite (is_int (nval a)) (num-finite 0.0)
  (ite (>= (nval a) 0.0)
       (mk-num 0 (- (nval a) (to_real (to_int (nval a)))))
       (mk-num 0 (- (to_real (to_int (- (nval a)))) (- (nval a))))))))
"#;

pub fn find_z3() -> Result<(PathBuf, String), String> {
    if let Some(explicit) = env::var_os("TTS_Z3").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        let ver = probe_z3(&p)
            .ok_or_else(|| format!("TTS_Z3={} could not be executed as Z3", p.display()))?;
        return Ok((p, ver));
    }
    if let Some(path_env) = env::var_os("PATH") {
        for dir in env::split_paths(&path_env) {
            let candidate = dir.join("z3");
            if candidate.is_file()
                && let Some(ver) = probe_z3(&candidate)
            {
                return Ok((candidate, ver));
            }
        }
    }
    if let Some(home) = env::var_os("HOME") {
        let verus_z3 = Path::new(&home).join(".verus/verus-x86-linux/z3");
        if verus_z3.is_file()
            && let Some(ver) = probe_z3(&verus_z3)
        {
            return Ok((verus_z3, ver));
        }
    }
    Err(
        "z3 solver not found (set TTS_Z3, add z3 to PATH, or install ~/.verus/verus-x86-linux/z3)"
            .to_string(),
    )
}

fn probe_z3(bin: &Path) -> Option<String> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn smt_real_literal(n: f64) -> String {
    if n.is_nan() {
        return "num-nan".to_string();
    }
    if n.is_infinite() {
        return if n.is_sign_positive() {
            "num-pinf".to_string()
        } else {
            "num-ninf".to_string()
        };
    }
    if n == 0.0 {
        return if n.is_sign_negative() {
            "(num-finite (- 0.0))".to_string()
        } else {
            "(num-finite 0.0)".to_string()
        };
    }
    let abs = n.abs();
    if abs.fract() == 0.0 && abs <= 9_007_199_254_740_992.0 {
        let whole = abs as u64;
        if n < 0.0 {
            return format!("(num-finite (- {whole}.0))");
        }
        return format!("(num-finite {whole}.0)");
    }
    // Exact decimal rational conversion for finite floats:
    let s = tts_engine::engine::number::format_f64(abs);
    let rational = decimal_to_smt_real(&s);
    if n < 0.0 {
        format!("(num-finite (- {rational}))")
    } else {
        format!("(num-finite {rational})")
    }
}

fn decimal_to_smt_real(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let (mant, exp_val): (&str, i32) = match lower.split_once('e') {
        Some((m, e)) => (m, e.parse().unwrap_or(0)),
        None => (lower.as_str(), 0),
    };
    let (int_part, frac_part) = match mant.split_once('.') {
        Some((i, f)) => (i, f),
        None => (mant, ""),
    };
    let digits = format!("{int_part}{frac_part}");
    let digits_trimmed = digits.trim_start_matches('0');
    if digits_trimmed.is_empty() {
        return "0.0".to_string();
    }
    let total_exp = exp_val - (frac_part.len() as i32);
    if total_exp == 0 {
        format!("{digits_trimmed}.0")
    } else if total_exp > 0 {
        let zeros = "0".repeat(total_exp as usize);
        format!("{digits_trimmed}{zeros}.0")
    } else {
        let den_zeros = "0".repeat((-total_exp) as usize);
        format!("(/ {digits_trimmed}.0 1{den_zeros}.0)")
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

pub(super) fn run_z3_oneshot(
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

pub(super) fn run_z3_batch_oneshot(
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

pub(super) fn ctx_query(
    ctx: &mut super::domain::SymCtx<'_>,
    timeout_ms: u64,
    assertion: &str,
) -> Result<CheckResult, String> {
    if assertion == "false" {
        return Ok(CheckResult::Unsat);
    }
    let mut q = ctx.decls.clone();
    let _ = writeln!(q, "(assert {assertion})");
    if let Some(sess) = ctx.session.as_deref_mut() {
        return sess.query(timeout_ms, &q, &ctx.model_vars);
    }
    let z3_bin = ctx.z3_bin.ok_or_else(|| "missing z3 solver".to_string())?;
    run_z3_oneshot(z3_bin, timeout_ms, &q, &ctx.model_vars)
}

pub(super) fn ctx_batch_statuses(
    ctx: &mut super::domain::SymCtx<'_>,
    timeout_ms: u64,
    exprs: &[String],
) -> Result<Vec<String>, String> {
    if let Some(sess) = ctx.session.as_deref_mut() {
        return sess.batch_statuses(timeout_ms, &ctx.decls, exprs);
    }
    let z3_bin = ctx.z3_bin.ok_or_else(|| "missing z3 solver".to_string())?;
    run_z3_batch_oneshot(z3_bin, timeout_ms, &ctx.decls, exprs)
}

pub(super) fn ctx_check_disjuncts(
    ctx: &mut super::domain::SymCtx<'_>,
    timeout_ms: u64,
    exprs: &[String],
) -> Result<CheckResult, String> {
    let owned: Vec<String> = exprs
        .iter()
        .filter(|e| e.as_str() != "false")
        .cloned()
        .collect();
    if owned.is_empty() {
        return Ok(CheckResult::Unsat);
    }
    if owned.len() == 1 {
        return ctx_query(ctx, timeout_ms, &owned[0]);
    }
    let mut fast_or = String::from("(or");
    for e in &owned {
        fast_or.push(' ');
        fast_or.push_str(e);
    }
    fast_or.push(')');
    match ctx_query(ctx, timeout_ms.min(150), &fast_or)? {
        CheckResult::Unsat => return Ok(CheckResult::Unsat),
        CheckResult::Sat(m) => return Ok(CheckResult::Sat(m)),
        CheckResult::Unknown(_) => {}
    }
    let statuses = ctx_batch_statuses(ctx, timeout_ms, &owned)?;
    if statuses.len() == owned.len() && statuses.iter().all(|s| s == "unsat") {
        return Ok(CheckResult::Unsat);
    }
    for (i, st) in statuses.iter().enumerate() {
        if st == "sat"
            && let Some(e) = owned.get(i)
        {
            return ctx_query(ctx, timeout_ms, e);
        }
    }
    let reason = statuses
        .into_iter()
        .find(|s| s != "unsat")
        .unwrap_or_else(|| "incomplete batch z3 output".to_string());
    Ok(CheckResult::Unknown(reason))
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

fn parse_one(bytes: &[u8], pos: &mut usize) -> Option<Sexp> {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    if *pos >= bytes.len() {
        return None;
    }
    match bytes[*pos] {
        b'(' => {
            *pos += 1;
            let mut items = Vec::new();
            loop {
                while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
                    *pos += 1;
                }
                if *pos >= bytes.len() {
                    break;
                }
                if bytes[*pos] == b')' {
                    *pos += 1;
                    break;
                }
                if let Some(child) = parse_one(bytes, pos) {
                    items.push(child);
                } else {
                    break;
                }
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

fn eval_sexp_val(s: &Sexp) -> Option<SmtVal> {
    match s {
        Sexp::Str(st) => Some(SmtVal::Str(st.clone())),
        Sexp::Atom(a) => {
            if a == "true" {
                return Some(SmtVal::Bool(true));
            }
            if a == "false" {
                return Some(SmtVal::Bool(false));
            }
            if !a.contains('.')
                && let Ok(i) = a.parse::<i64>()
            {
                return Some(SmtVal::Int(i));
            }
            a.parse::<f64>().ok().map(SmtVal::Real)
        }
        Sexp::List(items) => match items.as_slice() {
            [Sexp::Atom(op), arg] if op == "-" => match eval_sexp_val(arg)? {
                SmtVal::Int(i) => Some(SmtVal::Int(-i)),
                SmtVal::Real(r) => Some(SmtVal::Real(-r)),
                _ => None,
            },
            [Sexp::Atom(op), num, den] if op == "/" => {
                let n = match eval_sexp_val(num)? {
                    SmtVal::Int(i) => i as f64,
                    SmtVal::Real(r) => r,
                    _ => return None,
                };
                let d = match eval_sexp_val(den)? {
                    SmtVal::Int(i) => i as f64,
                    SmtVal::Real(r) => r,
                    _ => return None,
                };
                Some(SmtVal::Real(n / d))
            }
            _ => None,
        },
    }
}

pub(super) fn parse_get_value(raw: &str) -> HashMap<String, SmtVal> {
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

pub(super) fn num_to_smt_str(ctx: &mut super::domain::SymCtx<'_>, n: &str) -> String {
    if let Some(f) = super::interp_sym::parse_const_finite(n)
        && f.fract() == 0.0
        && f.abs() <= 9_007_199_254_740_991.0
    {
        let units: Vec<u16> = format!("{}", f as i64).encode_utf16().collect();
        return smt_string_literal(&units);
    }
    let fallback = ctx.fresh_decl("n2s", "String");
    ctx.assert_global(&format!("(not (= {fallback} \"\"))"));
    format!(
        "(ite (= (nkind {n}) 2) \"NaN\" \
         (ite (= (nkind {n}) 1) \"Infinity\" \
         (ite (= (nkind {n}) (- 1)) \"-Infinity\" \
         (ite (and (>= (nval {n}) 0.0) (is_int (nval {n}))) (str.from_int (to_int (nval {n}))) \
         (ite (is_int (nval {n})) (str.++ \"-\" (str.from_int (to_int (- (nval {n}))))) {fallback})))))"
    )
}

pub(super) fn sym_rem(ctx: &mut super::domain::SymCtx<'_>, a: &str, b: &str) -> String {
    if b == "(num-finite 1.0)" || b == "(num-finite (- 1.0))" {
        return format!("(num-rem1 {a})");
    }
    let q = ctx.fresh_decl("rem_q", "Int");
    let r_expr = format!("(- (nval {a}) (* (to_real {q}) (nval {b})))");
    let abs_b = format!("(ite (>= (nval {b}) 0.0) (nval {b}) (- (nval {b})))");
    ctx.assert_global(&format!(
        "(=> (and (= (nkind {a}) 0) (= (nkind {b}) 0) (not (= (nval {b}) 0.0))) \
             (ite (>= (nval {a}) 0.0) \
                  (and (>= {r_expr} 0.0) (< {r_expr} {abs_b})) \
                  (and (<= {r_expr} 0.0) (< (- {r_expr}) {abs_b}))))"
    ));
    format!(
        "(ite (or (= (nkind {a}) 2) (= (nkind {b}) 2) (not (= (nkind {a}) 0))) num-nan \
         (ite (not (= (nkind {b}) 0)) {a} \
         (ite (= (nval {b}) 0.0) num-nan (mk-num 0 {r_expr}))))"
    )
}

fn sym_add_sub(ctx: &mut super::domain::SymCtx<'_>, x: &str, y: &str, is_sub: bool) -> String {
    match (
        super::interp_sym::parse_const_finite(x),
        super::interp_sym::parse_const_finite(y),
    ) {
        (Some(fx), Some(fy)) => return smt_real_literal(if is_sub { fx - fy } else { fx + fy }),
        (Some(0.0), None) if !is_sub => return y.to_string(),
        (_, Some(0.0)) => return x.to_string(),
        _ => {}
    }
    let op = if is_sub { "num-sub" } else { "num-add" };
    let out = format!("({op} {x} {y})");
    if let (Some(fa), Some(fb)) = (ctx.lookup_frac(x), ctx.lookup_frac(y)) {
        let (frac_smt, min_i, max_excl) = match (fa.frac_smt.as_str(), fb.frac_smt.as_str(), is_sub)
        {
            (_, "0.0", _) => (fa.frac_smt, fa.min_i, fa.max_excl),
            ("0.0", _, true) => (format!("(- {})", fb.frac_smt), -fb.max_excl, 1 - fb.min_i),
            ("0.0", _, false) => (fb.frac_smt, fb.min_i, fb.max_excl),
            (_, _, true) => (
                format!("(- {} {})", fa.frac_smt, fb.frac_smt),
                fa.min_i - fb.max_excl,
                fa.max_excl - fb.min_i,
            ),
            (_, _, false) => (
                format!("(+ {} {})", fa.frac_smt, fb.frac_smt),
                fa.min_i + fb.min_i,
                fa.max_excl + fb.max_excl,
            ),
        };
        ctx.insert_frac(
            &out,
            super::domain::smt_and_all(&[fa.kind_ok, fb.kind_ok]),
            frac_smt,
            min_i,
            max_excl,
        );
    }
    out
}

pub(super) fn sym_add(ctx: &mut super::domain::SymCtx<'_>, x: &str, y: &str) -> String {
    sym_add_sub(ctx, x, y, false)
}

pub(super) fn sym_sub(ctx: &mut super::domain::SymCtx<'_>, x: &str, y: &str) -> String {
    sym_add_sub(ctx, x, y, true)
}

pub(super) fn sym_mul(ctx: &mut super::domain::SymCtx<'_>, x: &str, y: &str) -> String {
    let fx = super::interp_sym::parse_const_finite(x);
    let fy = super::interp_sym::parse_const_finite(y);
    if let (Some(a), Some(b)) = (fx, fy) {
        return smt_real_literal(a * b);
    }
    if let Some((c, other)) = fx.map(|c| (c, y)).or_else(|| fy.map(|c| (c, x))) {
        if c == 0.0 {
            return format!("(ite (= (nkind {other}) 0) (num-finite 0.0) num-nan)");
        }
        if c == 1.0 {
            return other.to_string();
        }
        if c == -1.0 {
            return format!("(num-neg {other})");
        }
        if let Some(c_real) = smt_real_literal(c)
            .strip_prefix("(num-finite ")
            .and_then(|r| r.strip_suffix(')'))
        {
            let inf_arm = if c > 0.0 {
                other.to_string()
            } else {
                format!("(num-neg {other})")
            };
            let out = format!(
                "(ite (= (nkind {other}) 0) (mk-num 0 (* {c_real} (nval {other}))) {inf_arm})"
            );
            if c.fract() == 0.0
                && c.abs() <= 16.0
                && let Some(fo) = ctx.lookup_frac(other)
            {
                let ci = c as i64;
                let (frac_smt, min_i, max_excl) = if fo.frac_smt == "0.0" {
                    ("0.0".to_string(), 0, 1)
                } else if ci > 0 {
                    (
                        format!("(* {ci}.0 {})", fo.frac_smt),
                        ci * fo.min_i,
                        ci * fo.max_excl,
                    )
                } else {
                    (
                        format!("(* (- {}.0) {})", -ci, fo.frac_smt),
                        ci * fo.max_excl,
                        ci * fo.min_i + 1,
                    )
                };
                ctx.insert_frac(&out, fo.kind_ok, frac_smt, min_i, max_excl);
            }
            return out;
        }
    }
    format!("(num-mul {x} {y})")
}
