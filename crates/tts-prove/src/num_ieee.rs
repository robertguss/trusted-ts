use std::collections::HashMap;
use std::fmt::Write;
use tts_engine::sim::synth::quote_utf16;
use tts_kernel::bytecode::Op;
use tts_kernel::message::Literal;

use crate::smt::{SmtVal, parse_const_finite, smt_real_literal, smt_string_literal};
use crate::types::{JsonTpl, SymVal};

pub(crate) fn input_constraint(kind: &str, val: &str, negative_zero: &str) -> String {
    format!(
        "(and (=> {negative_zero} (and (= {kind} 0) (= {val} 0.0))) \
              (=> (= {kind} 0) (and (<= (abs-real {val}) max-value) \
                (=> (>= (abs-real {val}) 4503599627370496.0) (is_int {val})))))"
    )
}

pub(crate) fn fold_arithmetic(op: Op, lhs: &str, rhs: &str) -> Option<String> {
    let (left, right) = (parse_const_finite(lhs), parse_const_finite(rhs));
    if let (Some(a), Some(b)) = (left, right) {
        return Some(smt_real_literal(match op {
            Op::Add => a + b,
            Op::Sub => a - b,
            Op::Mul => a * b,
            Op::Div => a / b,
            _ => unreachable!(),
        }));
    }
    match op {
        Op::Mul if left == Some(1.0) => return Some(rhs.to_string()),
        Op::Mul | Op::Div if right == Some(1.0) => return Some(lhs.to_string()),
        Op::Mul if left == Some(-1.0) => return Some(format!("(num-neg {rhs})")),
        Op::Mul | Op::Div if right == Some(-1.0) => return Some(format!("(num-neg {lhs})")),
        Op::Add if left == Some(0.0) || right == Some(0.0) => {
            return Some(format!("(num-add {lhs} {rhs})"));
        }
        Op::Sub if right == Some(0.0) => return Some(format!("(num-sub {lhs} {rhs})")),
        Op::Mul if left == Some(0.0) || right == Some(0.0) => {
            return Some(format!("(num-mul {lhs} {rhs})"));
        }
        Op::Div if right == Some(0.0) || left == Some(0.0) => {
            return Some(format!("(num-div {lhs} {rhs})"));
        }
        _ => {}
    }
    None
}

pub(crate) fn small_integer_step<'a>(op: Op, lhs: &'a str, rhs: &'a str) -> Option<(&'a str, f64)> {
    let small = |literal: &str| {
        parse_const_finite(literal).filter(|n| n.fract() == 0.0 && n.abs() <= 4503599627370496.0)
    };
    match op {
        Op::Add => small(rhs)
            .map(|n| (lhs, n))
            .or_else(|| small(lhs).map(|n| (rhs, n))),
        Op::Sub => small(rhs).map(|n| (lhs, -n)),
        _ => None,
    }
}

pub(crate) fn exact_operation(op: Op, lhs: &str, rhs: &str) -> String {
    let op_name = match op {
        Op::Add => "num-add",
        Op::Sub => "num-sub",
        Op::Mul => "num-mul",
        Op::Div => "num-div",
        _ => unreachable!(),
    };
    format!("({op_name} {lhs} {rhs})")
}

pub(crate) fn rounding_constraint(op: Op, lhs: &str, rhs: &str, raw: &str, result: &str) -> String {
    let exact = format!("(nval {raw})");
    let mag = format!("(abs-real {exact})");
    let rounded = format!("(nval {result})");
    let negative = match op {
        Op::Mul | Op::Div => format!("(xor (num-negative {lhs}) (num-negative {rhs}))"),
        _ => format!("(num-negative {raw})"),
    };
    let integer_result = format!("(is_int {exact})");
    let tiny = "0.000000000000000000000001";
    let mut rounding = format!(
        "(ite (not (= (nkind {raw}) 0)) (= {result} {raw})
         (ite (>= {mag} overflow-lim) (= {result} (num-inf {negative}))
              (and (= {result} (num-signed {rounded} {negative}))
                   (<= (abs-real {rounded}) max-value)
                   (=> (>= (abs-real {rounded}) 4503599627370496.0) (is_int {rounded}))
                   (=> (and (<= {mag} 9007199254740992.0) {integer_result}) (= {rounded} {exact}))
                   (=> (= {exact} 0.0) (= {rounded} 0.0))
                   (=> (> {exact} 0.0) (>= {rounded} 0.0))
                   (=> (< {exact} 0.0) (<= {rounded} 0.0))
                   (=> (> {mag} {tiny}) (distinct {rounded} 0.0))
                   (<= (abs-real (- {rounded} {exact})) (+ (/ {mag} 4503599627370496.0)
                       (ite (<= {mag} 9007199254740992.0) {tiny} 1.0))))))"
    );
    if matches!(op, Op::Add | Op::Sub) {
        let (nonnegative, nonpositive) = if op == Op::Add {
            ("num-ge", "num-le")
        } else {
            ("num-le", "num-ge")
        };
        let reverse = if op == Op::Add {
            format!(
                "(=> (>= (nval {lhs}) 0.0) (num-ge {result} {rhs})) \
                     (=> (<= (nval {lhs}) 0.0) (num-le {result} {rhs}))"
            )
        } else {
            String::new()
        };
        rounding = format!(
            "(and {rounding} (=> (and (num-is-finite {lhs}) (num-is-finite {rhs}))
                (and (=> (>= (nval {rhs}) 0.0) ({nonnegative} {result} {lhs}))
                     (=> (<= (nval {rhs}) 0.0) ({nonpositive} {result} {lhs})) {reverse})))"
        );
    }
    if op == Op::Add {
        rounding = format!(
            "(and {rounding} (=> (and (num-ge {lhs} (num-finite 0.0)) (num-ge {rhs} (num-finite 0.0)))
                (num-ge {result} (num-finite 0.0))))"
        );
    } else if op == Op::Mul && lhs == rhs {
        rounding = format!(
            "(and {rounding} (=> (not (num-is-nan {lhs})) (num-ge {result} (num-finite 0.0))))"
        );
    }
    if let Some((input, step)) = small_integer_step(op, lhs, rhs) {
        let threshold = smt_real_literal(step.abs() * 36028797018963968.0);
        let unchanged = format!(
            "(or (not (= (nkind {input}) 0)) (>= (abs-real (nval {input})) (nval {threshold})))"
        );
        let comparison = if step > 0.0 { "num-ge" } else { "num-le" };
        format!(
            "(and (= (nkind {result}) (nkind {input}))
                  (=> (= (nkind {input}) 0)
                      (and ({comparison} {result} {input})
                           (=> (num-le {input} {threshold}) (num-le {result} {threshold}))
                           (=> (num-ge {input} (num-neg {threshold})) (num-ge {result} (num-neg {threshold})))))
                  (ite {unchanged} (= {result} {input}) {rounding}))"
        )
    } else {
        rounding
    }
}

fn model_bool(model: &HashMap<String, SmtVal>, var: &str) -> bool {
    matches!(model.get(var), Some(SmtVal::Bool(true)))
}

fn quote_str(s: &str) -> String {
    quote_utf16(&s.encode_utf16().collect::<Vec<u16>>())
}

pub(crate) fn materialize_tpl(
    tpl: &JsonTpl,
    model: &HashMap<String, SmtVal>,
    arr_elems: &HashMap<(usize, usize), JsonTpl>,
) -> Option<String> {
    match tpl {
        JsonTpl::Unserializable | JsonTpl::Undefined => None,
        JsonTpl::Const(s) => Some(s.clone()),
        JsonTpl::Bool(v) => Some(model_bool(model, v).to_string()),
        JsonTpl::Str(v) => Some(quote_str(match model.get(v) {
            Some(SmtVal::Str(s)) => s.as_str(),
            _ => "",
        })),
        JsonTpl::Num {
            kind_var,
            val_var,
            neg_zero_var,
        } => {
            if model_bool(model, neg_zero_var) {
                return Some("-0".to_string());
            }
            match model.get(kind_var) {
                Some(SmtVal::Int(2)) => return None,
                Some(SmtVal::Int(1)) => return Some("1e400".to_string()),
                Some(SmtVal::Int(-1)) => return Some("-1e400".to_string()),
                _ => {}
            }
            let r = match model.get(val_var) {
                Some(SmtVal::Real(f)) => *f,
                Some(SmtVal::Int(i)) => *i as f64,
                _ => 0.0,
            };
            r.is_finite()
                .then(|| tts_engine::engine::number::format_f64(r))
        }
        JsonTpl::ArrayExact(items) => Some(format!(
            "[{}]",
            items
                .iter()
                .map(|it| materialize_tpl(it, model, arr_elems))
                .collect::<Option<Vec<_>>>()?
                .join(",")
        )),
        JsonTpl::ArraySym { arr_id, len_var } => {
            let len = match model.get(len_var) {
                Some(SmtVal::Int(i)) if *i >= 0 => (*i as usize).min(24),
                _ => 0,
            };
            let parts = (0..len)
                .map(|i| {
                    arr_elems.get(&(*arr_id, i)).map_or_else(
                        || Some("0".to_string()),
                        |et| materialize_tpl(et, model, arr_elems),
                    )
                })
                .collect::<Option<Vec<_>>>()?;
            Some(format!("[{}]", parts.join(",")))
        }
        JsonTpl::Object(fields) => {
            let mut kvs = Vec::new();
            for (k, opt_var, ft) in fields {
                if opt_var.as_ref().is_none_or(|pv| model_bool(model, pv)) {
                    kvs.push(format!(
                        "{}:{}",
                        quote_str(k),
                        materialize_tpl(ft, model, arr_elems)?
                    ));
                }
            }
            Some(format!("{{{}}}", kvs.join(",")))
        }
        JsonTpl::OpenObject { fields, extra } => {
            let mut object = materialize_tpl(&JsonTpl::Object(fields.clone()), model, arr_elems)?;
            if model_bool(model, &extra.0) {
                object.pop();
                if object.len() > 1 {
                    object.push(',');
                }
                let key = materialize_tpl(&extra.1, model, arr_elems)?;
                let value = materialize_tpl(&extra.2, model, arr_elems)?;
                let _ = write!(object, "{key}:{value}}}");
            }
            Some(object)
        }
        JsonTpl::Collection { is_map, row } => {
            let key = if *is_map { "__tts_map" } else { "__tts_set" };
            let entry = if !model_bool(model, &row.0) {
                String::new()
            } else {
                let entry_key = materialize_tpl(&row.1, model, arr_elems)?;
                if *is_map {
                    let mut value = &row.2;
                    while let JsonTpl::Choice {
                        cond_var,
                        then_tpl,
                        else_tpl,
                    } = value
                    {
                        value = if model_bool(model, cond_var) {
                            then_tpl
                        } else {
                            else_tpl
                        };
                    }
                    if matches!(value, JsonTpl::Undefined) {
                        format!("[{entry_key}]")
                    } else {
                        format!(
                            "[{entry_key},{}]",
                            materialize_tpl(value, model, arr_elems)?
                        )
                    }
                } else {
                    entry_key
                }
            };
            Some(format!("{{\"{key}\":[{entry}]}}"))
        }
        JsonTpl::Choice {
            cond_var,
            then_tpl,
            else_tpl,
        } => materialize_tpl(
            if model_bool(model, cond_var) {
                then_tpl
            } else {
                else_tpl
            },
            model,
            arr_elems,
        ),
    }
}

pub(crate) fn literal_val_and_tpl(lit: &Literal) -> (SymVal, JsonTpl) {
    match lit {
        Literal::Number(n) => {
            let json = match (n.is_infinite(), n.is_sign_positive()) {
                (true, true) => "1e400".to_string(),
                (true, false) => "-1e400".to_string(),
                (false, false) if *n == 0.0 => "-0".to_string(),
                (false, _) => tts_engine::engine::number::format_f64(*n),
            };
            (SymVal::Num(smt_real_literal(*n)), JsonTpl::Const(json))
        }
        Literal::Text(units) => (
            SymVal::Str(smt_string_literal(units)),
            JsonTpl::Const(quote_utf16(units)),
        ),
        Literal::Bool(b) => {
            let s = b.to_string();
            (SymVal::Bool(s.clone()), JsonTpl::Const(s))
        }
        Literal::Null => (SymVal::Null, JsonTpl::Const("null".to_string())),
    }
}
