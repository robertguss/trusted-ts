//! Z3 4.16.0 SMT-LIB2 solver discovery, IEEE-754/String prelude, pure SMT builders, and model parser (`contract.md` §10.2).

use std::collections::HashMap;
use std::env;
use std::fmt::Write;
use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const SMT_PRELUDE: &str = r#"(set-logic ALL)
(set-option :produce-models true)
(declare-datatypes ((SymNum 0)) (((mk-num (nkind Int) (nval Real) (nzneg Bool)))))
(define-fun max-value () Real 179769313486231570814527423731704356798070567525844996598917476803157260780028538760589558632766878171540458953514382464234321326889464182768467546703537516986049910576551282076245490090389328944075868508455133942304583236903222948165808559332123348274797826204144723168738177180919299881250404026184124858368.0)
(define-fun overflow-lim () Real 179769313486231580793728971405303415079934132710037826936173778980444968292764750946649017977587207096330286416692887910946555547851940402630657488671505820681908902000708383676273854845817711531764475730270069855571366959622842914819860834936475292719074168444365510704342711559699508093042880177904174497792.0)
(define-fun abs-real ((r Real)) Real (ite (< r 0.0) (- r) r))
(define-fun num-finite ((r Real)) SymNum (mk-num 0 r false))
(define-fun num-nzero () SymNum (mk-num 0 0.0 true))
(define-fun num-nan () SymNum (mk-num 2 0.0 false))
(define-fun num-pinf () SymNum (mk-num 1 0.0 false))
(define-fun num-ninf () SymNum (mk-num (- 1) 0.0 false))
(define-fun num-negative ((a SymNum)) Bool (or (= (nkind a) (- 1)) (< (nval a) 0.0) (nzneg a)))
(define-fun num-zero ((negative Bool)) SymNum (ite negative num-nzero (num-finite 0.0)))
(define-fun num-signed ((r Real) (negative Bool)) SymNum (mk-num 0 r (and (= r 0.0) negative)))
(define-fun num-inf ((negative Bool)) SymNum (ite negative num-ninf num-pinf))
(define-fun num-truthy ((a SymNum)) Bool (and (not (= (nkind a) 2)) (or (not (= (nkind a) 0)) (not (= (nval a) 0.0)))))
(define-fun num-neg ((a SymNum)) SymNum
  (ite (= (nkind a) 2) num-nan
  (ite (not (= (nkind a) 0)) (num-inf (not (num-negative a)))
       (num-signed (- (nval a)) (not (nzneg a))))))
(define-fun num-add ((a SymNum) (b SymNum)) SymNum
  (ite (or (= (nkind a) 2) (= (nkind b) 2) (and (not (= (nkind a) 0)) (not (= (nkind b) 0)) (distinct (nkind a) (nkind b)))) num-nan
  (ite (not (= (nkind a) 0)) a
  (ite (not (= (nkind b) 0)) b (num-signed (+ (nval a) (nval b)) (and (nzneg a) (nzneg b)))))))
(define-fun num-sub ((a SymNum) (b SymNum)) SymNum (num-add a (num-neg b)))
(define-fun num-mul ((a SymNum) (b SymNum)) SymNum
  (let ((negative (xor (num-negative a) (num-negative b))))
    (ite (or (= (nkind a) 2) (= (nkind b) 2)
             (and (not (= (nkind a) 0)) (= (nkind b) 0) (= (nval b) 0.0))
             (and (not (= (nkind b) 0)) (= (nkind a) 0) (= (nval a) 0.0))) num-nan
    (ite (or (not (= (nkind a) 0)) (not (= (nkind b) 0))) (num-inf negative)
         (num-signed (* (nval a) (nval b)) negative)))))
(define-fun num-div ((a SymNum) (b SymNum)) SymNum
  (let ((negative (xor (num-negative a) (or (= (nkind b) (- 1)) (< (nval b) 0.0) (nzneg b)))))
    (ite (or (= (nkind a) 2) (= (nkind b) 2) (and (not (= (nkind a) 0)) (not (= (nkind b) 0)))) num-nan
    (ite (not (= (nkind a) 0)) (num-inf negative)
    (ite (not (= (nkind b) 0)) (num-zero negative)
    (ite (= (nval b) 0.0) (ite (= (nval a) 0.0) num-nan (num-inf negative))
         (num-signed (/ (nval a) (nval b)) negative)))))))
(define-fun num-eq ((a SymNum) (b SymNum)) Bool (and (not (= (nkind a) 2)) (not (= (nkind b) 2)) (= (nkind a) (nkind b)) (or (not (= (nkind a) 0)) (= (nval a) (nval b)))))
(define-fun num-lt ((a SymNum) (b SymNum)) Bool
  (and (not (= (nkind a) 2)) (not (= (nkind b) 2))
       (or (and (= (nkind a) (- 1)) (not (= (nkind b) (- 1)))) (and (= (nkind b) 1) (not (= (nkind a) 1))) (and (= (nkind a) 0) (= (nkind b) 0) (< (nval a) (nval b))))))
(define-fun num-le ((a SymNum) (b SymNum)) Bool (or (num-lt a b) (num-eq a b)))
(define-fun num-gt ((a SymNum) (b SymNum)) Bool (num-lt b a))
(define-fun num-ge ((a SymNum) (b SymNum)) Bool (num-le b a))
(define-fun num-is-int ((a SymNum)) Bool (and (= (nkind a) 0) (is_int (nval a))))
(define-fun num-is-finite ((a SymNum)) Bool (= (nkind a) 0))
(define-fun num-is-nan ((a SymNum)) Bool (= (nkind a) 2))
(define-fun num-is-safe-int ((a SymNum)) Bool (and (= (nkind a) 0) (is_int (nval a)) (<= (- 9007199254740991.0) (nval a)) (<= (nval a) 9007199254740991.0)))
(define-fun num-abs ((a SymNum)) SymNum (ite (= (nkind a) 2) num-nan (ite (not (= (nkind a) 0)) num-pinf (num-finite (abs-real (nval a))))))
(define-fun num-min ((a SymNum) (b SymNum)) SymNum (ite (or (= (nkind a) 2) (= (nkind b) 2)) num-nan (ite (or (num-lt a b) (and (num-eq a b) (nzneg a))) a b)))
(define-fun num-max ((a SymNum) (b SymNum)) SymNum (ite (or (= (nkind a) 2) (= (nkind b) 2)) num-nan (ite (or (num-gt a b) (and (num-eq a b) (nzneg b))) a b)))
(define-fun num-rem1 ((a SymNum)) SymNum
  (ite (not (= (nkind a) 0)) num-nan
       (num-signed (ite (>= (nval a) 0.0)
                        (- (nval a) (to_real (to_int (nval a))))
                        (- (to_real (to_int (- (nval a)))) (- (nval a))))
                   (num-negative a))))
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
    if s == "num-nzero" {
        return Some(-0.0);
    }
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
        if item == absorb || kept.contains(&smt_not(item)) {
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
    if n == 0.0 && n.is_sign_negative() {
        return "num-nzero".to_string();
    }
    let abs = n.abs();
    let mag = if abs.fract() == 0.0 && abs <= 9_007_199_254_740_992.0 {
        format!("{}.0", abs as u64)
    } else {
        let exact = format!("{abs:.1074}");
        let digits = exact.trim_end_matches('0');
        if digits.ends_with('.') {
            format!("{digits}0")
        } else {
            digits.to_string()
        }
    };
    wrap_finite(n < 0.0, &mag)
}

pub(crate) const Z3_MAX_CODE_POINT: u32 = 0x2ffff;

pub fn smt_string_literal(units: &[u16]) -> String {
    let mut out = String::from("\"");
    for ch in char::decode_utf16(units.iter().copied()) {
        match ch {
            Ok('"') => out.push_str("\"\""),
            Ok(c) if (' '..='~').contains(&c) && c != '\\' => out.push(c),
            Ok(c) if u32::from(c) > Z3_MAX_CODE_POINT => {
                let mut pair = [0; 2];
                for unit in c.encode_utf16(&mut pair) {
                    let _ = write!(out, "\\u{{{unit:x}}}");
                }
            }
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
    let stdin = child.stdin.take();
    let out = std::thread::scope(|scope| {
        if let Some(mut stdin) = stdin {
            scope.spawn(move || {
                let _ = stdin.write_all(script.as_bytes());
            });
        }
        child.wait_with_output()
    })
    .map_err(|e| format!("failed waiting for z3: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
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

fn decode_smt_str_lit(lit: &str) -> Option<Vec<u16>> {
    let inner = lit.strip_prefix('"')?.strip_suffix('"')?;
    let (mut units, mut chars, mut buf) =
        (Vec::with_capacity(inner.len()), inner.chars(), [0u16; 2]);
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                (chars.next() == Some('"')).then(|| units.push(u16::from(b'"')))?;
            }
            '\\' => {
                if chars.next() != Some('u') || chars.next() != Some('{') {
                    return None;
                }
                let hex: String = chars.by_ref().take_while(|&hc| hc != '}').collect();
                let cp = u32::from_str_radix(&hex, 16).ok()?;
                if cp <= 0xFFFF {
                    units.push(cp as u16);
                } else {
                    units.extend_from_slice(char::from_u32(cp)?.encode_utf16(&mut buf));
                }
            }
            _ => units.extend_from_slice(c.encode_utf16(&mut buf)),
        }
    }
    Some(units)
}

pub(crate) fn resolve_concrete_smt_str(s: &str, conds: &[String]) -> Option<Vec<u16>> {
    if let Some(u) = decode_smt_str_lit(s) {
        return Some(u);
    }
    let (lhs_pat, rhs_pat) = (format!("(= {s} "), format!(" {s})"));
    for c in conds {
        let rest = c
            .strip_prefix(&lhs_pat)
            .and_then(|r| r.strip_suffix(')'))
            .or_else(|| c.strip_prefix("(= ").and_then(|r| r.strip_suffix(&rhs_pat)));
        if let Some(u) = rest.and_then(decode_smt_str_lit) {
            return Some(u);
        }
    }
    None
}
pub(crate) fn index_eq(a: &str, b: &str) -> String {
    if a == b {
        "true".to_string()
    } else {
        format!("(= {a} {b})")
    }
}

pub(crate) fn matches_key(query: &str, key: &str) -> String {
    if query == key {
        "true".to_string()
    } else if query.starts_with('"') && key.starts_with('"') {
        "false".to_string()
    } else {
        format!("(= {query} {key})")
    }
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
