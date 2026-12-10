//! Deterministic runnable `tts test` counterexample generator (`tts prove --emit-test=<dir>`, `contract.md` §10.2).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use tts_engine::sim::manifest_spec::{JsonVal, parse_json};
use tts_kernel::bytecode::Program;
use tts_kernel::image::Image;
use tts_kernel::message::refused_property;
use tts_kernel::names::Names;
use tts_kernel::value::{Tag, Value};

use crate::symexec::{
    ActorProofReport, ObligationReport, ObligationStatus, timer_cex_uses_cancelled,
};

pub(crate) struct EmitActorInput<'a> {
    pub actor: &'a str,
    pub kind_name: &'a str,
    pub source_path: &'a Path,
    pub program: &'a Program,
    pub names: &'a Names,
    pub report: &'a ActorProofReport,
}

#[derive(Default, Debug)]
pub(crate) struct EmitSummary {
    pub written: Vec<PathBuf>,
    pub skipped: Vec<(String, &'static str, String)>,
}

fn sanitize_ident(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out
}

fn sanitize_file_part(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() { "_".to_string() } else { out }
}

fn is_literal_key(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && !refused_property(s.encode_utf16())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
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
    out
}

fn format_number(n: f64) -> String {
    if n.is_nan() {
        return "Number.NaN".to_string();
    }
    if n.is_infinite() {
        return if n.is_sign_negative() {
            "Number.NEGATIVE_INFINITY".to_string()
        } else {
            "Number.POSITIVE_INFINITY".to_string()
        };
    }
    if n == 0.0 && n.is_sign_negative() {
        return "-0".to_string();
    }
    if n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0 {
        return format!("{}", n as i64);
    }
    format!("{n}")
}

fn format_json_literal(value: &JsonVal, uses_entries: &mut bool) -> String {
    match value {
        JsonVal::Null => "null".to_string(),
        JsonVal::Bool(b) => b.to_string(),
        JsonVal::Num(n) => format_number(*n),
        JsonVal::Str(s) => json_quote(s),
        JsonVal::Arr(items) => {
            let parts = items
                .iter()
                .map(|child| format_json_literal(child, uses_entries))
                .collect::<Vec<_>>();
            format!("[{}]", parts.join(", "))
        }
        JsonVal::Obj(entries) => {
            if let [(key, JsonVal::Arr(items))] = entries.as_slice() {
                if key == "__tts_set" {
                    if items.is_empty() {
                        return "new Set()".to_string();
                    }
                    let elems = items
                        .iter()
                        .map(|item| format_json_literal(item, uses_entries))
                        .collect::<Vec<_>>();
                    return format!("new Set([{}])", elems.join(", "));
                }
                if key == "__tts_map" {
                    if items.is_empty() {
                        return "new Map()".to_string();
                    }
                    let pairs = items
                        .iter()
                        .map(|item| match item {
                            JsonVal::Arr(parts) if parts.len() == 1 => format!(
                                "[{}, undefined]",
                                format_json_literal(&parts[0], uses_entries)
                            ),
                            JsonVal::Arr(parts) if parts.len() == 2 => format!(
                                "[{}, {}]",
                                format_json_literal(&parts[0], uses_entries),
                                format_json_literal(&parts[1], uses_entries)
                            ),
                            other => format_json_literal(other, uses_entries),
                        })
                        .collect::<Vec<_>>();
                    return format!("new Map([{}])", pairs.join(", "));
                }
            }
            if entries.is_empty() {
                return "{}".to_string();
            }
            let all_ident = entries.iter().all(|(k, _)| is_literal_key(k));
            if all_ident {
                let fields = entries
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", format_json_literal(v, uses_entries)))
                    .collect::<Vec<_>>();
                format!("{{ {} }}", fields.join(", "))
            } else {
                *uses_entries = true;
                let pairs = entries
                    .iter()
                    .map(|(k, v)| {
                        format!(
                            "[{}, {}]",
                            json_quote(k),
                            format_json_literal(v, uses_entries)
                        )
                    })
                    .collect::<Vec<_>>();
                format!("cexObject([{}])", pairs.join(", "))
            }
        }
    }
}

fn format_image_literal(
    image: &Image,
    val: Value,
    names: &Names,
    uses_entries: &mut bool,
) -> String {
    match val.tag() {
        Tag::Undefined => "undefined".to_string(),
        Tag::Null => "null".to_string(),
        Tag::False => "false".to_string(),
        Tag::True => "true".to_string(),
        Tag::Number => format_number(val.as_number().unwrap_or(0.0)),
        Tag::Str => json_quote(&String::from_utf16_lossy(image.units(val))),
        Tag::Arr => {
            let items = (0..image.array_len(val))
                .map(|i| format_image_literal(image, image.array_item(val, i), names, uses_entries))
                .collect::<Vec<_>>();
            format!("[{}]", items.join(", "))
        }
        Tag::Obj => {
            let len = image.object_len(val);
            if len == 0 {
                return "{}".to_string();
            }
            let entries: Vec<(String, String)> = (0..len)
                .map(|i| {
                    let (k, v) = image.object_entry(val, i);
                    let key = String::from_utf16_lossy(names.units(k as u32));
                    let val_str = format_image_literal(image, v, names, uses_entries);
                    (key, val_str)
                })
                .collect();
            if entries.iter().all(|(k, _)| is_literal_key(k)) {
                let fields = entries
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}"))
                    .collect::<Vec<_>>();
                format!("{{ {} }}", fields.join(", "))
            } else {
                *uses_entries = true;
                let pairs = entries
                    .iter()
                    .map(|(k, v)| format!("[{}, {v}]", json_quote(k)))
                    .collect::<Vec<_>>();
                format!("cexObject([{}])", pairs.join(", "))
            }
        }
        Tag::Set => {
            let entries = image.map_entries(val);
            if entries.is_empty() {
                return "new Set()".to_string();
            }
            let elems = entries
                .into_iter()
                .map(|(k, _)| json_quote(&String::from_utf16_lossy(image.units(k))))
                .collect::<Vec<_>>();
            format!("new Set([{}])", elems.join(", "))
        }
        Tag::Map => {
            let entries = image.map_entries(val);
            if entries.is_empty() {
                return "new Map()".to_string();
            }
            let pairs = entries
                .into_iter()
                .map(|(k, v)| {
                    format!(
                        "[{}, {}]",
                        json_quote(&String::from_utf16_lossy(image.units(k))),
                        format_image_literal(image, v, names, uses_entries)
                    )
                })
                .collect::<Vec<_>>();
            format!("new Map([{}])", pairs.join(", "))
        }
    }
}

fn canonical_existing(path: &Path) -> PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut cur = abs.as_path();
    let mut tail = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else { break };
        tail.push(name);
        let Some(parent) = cur.parent() else { break };
        cur = parent;
    }
    let mut base = fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    base
}

fn relative_import_path(out_file: &Path, target: &Path) -> String {
    let target_abs = canonical_existing(target);
    let base_dir = out_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base_abs = canonical_existing(base_dir);
    let base_comps: Vec<_> = base_abs.components().collect();
    let tgt_comps: Vec<_> = target_abs.components().collect();
    let mut common = 0;
    while common < base_comps.len()
        && common < tgt_comps.len()
        && base_comps[common] == tgt_comps[common]
    {
        common += 1;
    }
    let mut rel = PathBuf::new();
    for _ in common..base_comps.len() {
        rel.push("..");
    }
    for c in &tgt_comps[common..] {
        rel.push(c.as_os_str());
    }
    let s = rel.to_string_lossy().replace('\\', "/");
    if s.starts_with("./") || s.starts_with("../") {
        s
    } else {
        format!("./{s}")
    }
}

fn is_confirmed_error(ob_name: &str, vm_confirm: Option<&str>) -> bool {
    let Some(line) = vm_confirm else {
        return false;
    };
    let Ok(val) = parse_json(line) else {
        return false;
    };
    if val.get("error").is_none() {
        return false;
    }
    let min_id = match ob_name {
        "init_invariant" | "migrate_no_panic" | "migrate_preserves_invariant" => 1,
        _ => 2,
    };
    val.get("id")
        .and_then(JsonVal::as_u64)
        .is_some_and(|id| id >= min_id)
}

fn render_obligation_test(
    input: &EmitActorInput<'_>,
    ob: &ObligationReport,
    out_file: &Path,
) -> Result<String, String> {
    let cex = ob
        .counterexample
        .as_ref()
        .ok_or_else(|| "missing counterexample witness".to_string())?;
    if !is_confirmed_error(ob.name, cex.vm_confirmation.as_deref()) {
        let reason = if input.program.async_handle {
            "unconfirmed non-timer async capability counterexample"
        } else {
            "counterexample was not confirmed by the VM"
        };
        return Err(reason.to_string());
    }

    let import_path = json_quote(&relative_import_path(out_file, input.source_path));
    let fn_name = format!(
        "test_{}_{}",
        sanitize_ident(input.actor),
        sanitize_ident(ob.name)
    );
    let mut uses_entries = false;
    let mut body = String::with_capacity(256);
    let imports = match ob.name {
        "init_invariant" => {
            let start_lit = format_image_literal(
                &input.program.start,
                input.program.start.root(),
                input.names,
                &mut uses_entries,
            );
            let _ = writeln!(
                body,
                "\nexport function {fn_name}(): boolean {{\n  return invariant({start_lit}) === true;\n}}"
            );
            "invariant"
        }
        "migrate_no_panic" | "migrate_preserves_invariant" => {
            let old_raw = cex
                .state_json
                .as_deref()
                .ok_or_else(|| "missing old state witness".to_string())?;
            let old_lit = format_json_literal(&parse_json(old_raw)?, &mut uses_entries);
            if ob.name == "migrate_no_panic" {
                let _ = writeln!(
                    body,
                    "\nexport function {fn_name}(): boolean {{\n  migrate({old_lit});\n  return true;\n}}"
                );
                "migrate"
            } else {
                let _ = writeln!(
                    body,
                    "\nexport function {fn_name}(): boolean {{\n  const nextState = migrate({old_lit});\n  return invariant(nextState) === true;\n}}"
                );
                "invariant, migrate"
            }
        }
        "handle_no_panic" | "inductive_invariant" | "loop_invariant" => {
            let st_raw = cex
                .state_json
                .as_deref()
                .ok_or_else(|| "missing state witness".to_string())?;
            let msg_raw = cex
                .msg_json
                .as_deref()
                .ok_or_else(|| "missing message witness".to_string())?;
            let st_lit = format_json_literal(&parse_json(st_raw)?, &mut uses_entries);
            let msg_lit = format_json_literal(&parse_json(msg_raw)?, &mut uses_entries);
            let check_inv = input.program.invariant.is_some()
                && matches!(ob.name, "inductive_invariant" | "loop_invariant");
            if input.program.async_handle {
                let cancelled = timer_cex_uses_cancelled(
                    input.kind_name,
                    input.program,
                    input.names,
                    Some(st_raw),
                    Some(msg_raw),
                );
                let timer_ans = if cancelled {
                    r#"{ error: "cancelled" }"#
                } else {
                    "{ ok: true }"
                };
                let _ = writeln!(
                    body,
                    "\nexport async function {fn_name}(): Promise<boolean> {{"
                );
                if check_inv {
                    let _ = writeln!(body, "  if (invariant({st_lit}) !== true) return true;");
                }
                let _ = writeln!(
                    body,
                    "  const caps = {{\n    timer() {{ return Promise.resolve({timer_ans}); }},\n  }};"
                );
                if check_inv {
                    let _ = writeln!(
                        body,
                        "  const [nextState] = await handle({st_lit}, {msg_lit}, caps);\n  return invariant(nextState) === true;\n}}"
                    );
                } else {
                    let _ = writeln!(
                        body,
                        "  const out = await handle({st_lit}, {msg_lit}, caps);\n  return Array.isArray(out) && out.length === 2;\n}}"
                    );
                }
            } else {
                let _ = writeln!(body, "\nexport function {fn_name}(): boolean {{");
                if check_inv {
                    let _ = writeln!(
                        body,
                        "  if (invariant({st_lit}) !== true) return true;\n  const [nextState] = handle({st_lit}, {msg_lit});\n  return invariant(nextState) === true;\n}}"
                    );
                } else {
                    let _ = writeln!(
                        body,
                        "  const out = handle({st_lit}, {msg_lit});\n  return Array.isArray(out) && out.length === 2;\n}}"
                    );
                }
            }
            if check_inv {
                "handle, invariant"
            } else {
                "handle"
            }
        }
        other => return Err(format!("unsupported obligation {other}")),
    };
    let mut src = format!("import {{ {imports} }} from {import_path};\n");
    if uses_entries {
        src.push_str(
            "\nfunction cexObject(entries: unknown[][]) { return Object.fromEntries(entries); }\n",
        );
    }
    src.push_str(&body);
    Ok(src)
}

#[derive(Default, Debug)]
pub(crate) struct PreparedEmit {
    pub files: Vec<(PathBuf, String)>,
    pub skipped: Vec<(String, &'static str, String)>,
}

pub(crate) fn prepare_actor_tests(out_dir: &Path, input: &EmitActorInput<'_>) -> PreparedEmit {
    let mut out = PreparedEmit::default();
    let actor_part = sanitize_file_part(input.actor);
    for ob in &input.report.obligations {
        if ob.status != ObligationStatus::Falsified {
            continue;
        }
        let ob_part = sanitize_file_part(ob.name);
        let out_file = out_dir.join(format!("{actor_part}.{ob_part}.cex.test.ts"));
        match render_obligation_test(input, ob, &out_file) {
            Ok(source) => out.files.push((out_file, source)),
            Err(reason) => out.skipped.push((input.actor.to_string(), ob.name, reason)),
        }
    }
    out
}

pub(crate) fn write_prepared_tests(
    out_dir: &Path,
    batches: &[PreparedEmit],
) -> Result<EmitSummary, String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed creating --emit-test dir {}: {e}", out_dir.display()))?;
    let mut summary = EmitSummary::default();
    for batch in batches {
        for (out_file, source) in &batch.files {
            fs::write(out_file, source).map_err(|e| {
                format!(
                    "failed writing counterexample test {}: {e}",
                    out_file.display()
                )
            })?;
            summary.written.push(out_file.clone());
        }
        summary.skipped.extend(batch.skipped.iter().cloned());
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting_helpers_cover_all_json_and_image_types() {
        assert_eq!(sanitize_ident(""), "_");
        assert_eq!(sanitize_ident("1a-b"), "_1a_b");
        assert_eq!(sanitize_file_part(""), "_");
        assert_eq!(sanitize_file_part("a/b:c"), "a_b_c");
        assert!(!is_literal_key(""));
        assert!(!is_literal_key("__proto__"));
        assert!(!is_literal_key("a-b"));
        assert!(is_literal_key("$ok_1"));

        assert_eq!(
            json_quote("\"\\\x08\x0c\n\r\t\x02"),
            r#""\"\\\b\f\n\r\t\u0002""#
        );
        assert_eq!(format_number(f64::NAN), "Number.NaN");
        assert_eq!(format_number(f64::INFINITY), "Number.POSITIVE_INFINITY");
        assert_eq!(format_number(f64::NEG_INFINITY), "Number.NEGATIVE_INFINITY");
        assert_eq!(format_number(-0.0), "-0");
        assert_eq!(format_number(1.5), "1.5");
        assert_eq!(format_number(42.0), "42");

        let mut uses_entries = false;
        assert_eq!(
            format_json_literal(&JsonVal::Null, &mut uses_entries),
            "null"
        );
        assert_eq!(
            format_json_literal(&JsonVal::Bool(true), &mut uses_entries),
            "true"
        );
        assert_eq!(
            format_json_literal(&parse_json(r#"[1,"x",{}]"#).unwrap(), &mut uses_entries),
            r#"[1, "x", {}]"#
        );
        assert_eq!(
            format_json_literal(
                &parse_json(r#"{"__tts_set":[]}"#).unwrap(),
                &mut uses_entries
            ),
            "new Set()"
        );
        assert_eq!(
            format_json_literal(
                &parse_json(r#"{"__tts_set":["a"]}"#).unwrap(),
                &mut uses_entries
            ),
            r#"new Set(["a"])"#
        );
        assert_eq!(
            format_json_literal(
                &parse_json(r#"{"__tts_map":[]}"#).unwrap(),
                &mut uses_entries
            ),
            "new Map()"
        );
        assert_eq!(
            format_json_literal(
                &parse_json(r#"{"__tts_map":[["k"], ["a", 2], 9]}"#).unwrap(),
                &mut uses_entries
            ),
            r#"new Map([["k", undefined], ["a", 2], 9])"#
        );
        assert!(!uses_entries);
        let non_ident =
            format_json_literal(&parse_json(r#"{"a-b":1}"#).unwrap(), &mut uses_entries);
        assert!(uses_entries && non_ident.contains("cexObject"));

        let mut img = Image::default();
        let mut names = Names::default();
        let k_bad = u64::from(names.intern(&"x-y".encode_utf16().collect::<Vec<_>>()));
        let s_hi = img.string(&"hi".encode_utf16().collect::<Vec<_>>());
        let empty_obj = img.object(std::iter::empty());
        let bad_obj = img.object(std::iter::once((k_bad, Value::number(1.0))));
        let empty_set = img.set(&[]);
        let empty_map = img.map(&[]);
        let arr = img.array(&[
            Value::UNDEFINED,
            Value::NULL,
            Value::FALSE,
            Value::TRUE,
            Value::number(3.0),
            s_hi,
            empty_obj,
            bad_obj,
            empty_set,
            empty_map,
        ]);
        img.seal(arr);
        let mut img_entries = false;
        let rendered = format_image_literal(&img, img.root(), &names, &mut img_entries);
        assert!(img_entries);
        assert!(rendered.contains("undefined, null, false, true, 3, \"hi\", {}, cexObject([[\"x-y\", 1]]), new Set(), new Map()"));

        assert!(!is_confirmed_error("handle_no_panic", None));
        assert!(!is_confirmed_error("handle_no_panic", Some("not-json")));
        assert!(!is_confirmed_error(
            "handle_no_panic",
            Some(r#"{"id":2,"reply":1}"#)
        ));
        assert!(!is_confirmed_error(
            "handle_no_panic",
            Some(r#"{"id":1,"error":"x"}"#)
        ));
        assert!(is_confirmed_error(
            "init_invariant",
            Some(r#"{"id":1,"error":"x"}"#)
        ));
        assert!(is_confirmed_error(
            "handle_no_panic",
            Some(r#"{"id":2,"error":"x"}"#)
        ));

        #[cfg(unix)]
        {
            let root =
                std::env::temp_dir().join(format!("tts-emit-rel-sym-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let real_dir = root.join("private/work");
            fs::create_dir_all(&real_dir).unwrap();
            let link_dir = root.join("var_work");
            std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
            let target = link_dir.join("counter.ts");
            fs::write(&target, "export const start = 0;\n").unwrap();
            let out_file = link_dir.join("cex/counter.cex.test.ts");
            assert_eq!(relative_import_path(&out_file, &target), "../counter.ts");
            let _ = fs::remove_dir_all(&root);
        }
    }
}
