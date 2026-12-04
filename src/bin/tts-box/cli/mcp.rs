//! Model Context Protocol (`tts-box mcp`) schema derivation and JSON-RPC framing (`contract/boxes.md` §7).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(test)]
use tts::compiler::compile;
use tts::compiler::compile_file;
use tts_kernel::message::{Literal, MessageType, Object, Type};
use tts_kernel::names::Names;

use super::super::config::Manifest;
use super::super::json::quoted;

fn admits_caller(mt: &MessageType, ty_id: u32, caller_utf16: &[u16]) -> bool {
    match &mt.types[ty_id as usize] {
        Type::String => true,
        Type::Literal(Literal::Text(units)) => units.as_ref() == caller_utf16,
        Type::Union(members) => members
            .iter()
            .any(|m| admits_caller(mt, m.ty, caller_utf16)),
        _ => false,
    }
}

fn caller_object_msg(
    mt: &MessageType,
    obj: &Object,
    from_key: u32,
    msg_key: u32,
    caller_utf16: &[u16],
) -> Option<u32> {
    let mut has_from = false;
    let mut msg_ty = None;
    for field in obj.fields.iter() {
        if field.key == from_key {
            if !admits_caller(mt, field.ty, caller_utf16) {
                return None;
            }
            has_from = true;
        } else if field.key == msg_key {
            msg_ty = Some(field.ty);
        } else if !field.optional {
            return None;
        }
    }
    has_from.then_some(msg_ty).flatten()
}

fn extract_caller_members(mt: &MessageType, names: &Names) -> Option<Vec<u32>> {
    let from_u16: Vec<u16> = "from".encode_utf16().collect();
    let msg_u16: Vec<u16> = "msg".encode_utf16().collect();
    let caller_u16: Vec<u16> = "caller".encode_utf16().collect();
    let (from_key, msg_key) = (names.find(&from_u16)?, names.find(&msg_u16)?);

    let candidates: Vec<u32> = match &mt.types[mt.root as usize] {
        Type::Union(members) => members.iter().map(|m| m.ty).collect(),
        _ => vec![mt.root],
    };
    let mut found = Vec::new();
    for ty_id in candidates {
        if let Type::Object(obj) = &mt.types[ty_id as usize]
            && let Some(msg_ty) = caller_object_msg(mt, obj, from_key, msg_key, &caller_u16)
        {
            found.push(msg_ty);
        }
    }
    (!found.is_empty()).then_some(found)
}

fn find_cycles(
    mt: &MessageType,
    ty_id: u32,
    visiting: &mut HashSet<u32>,
    visited: &mut HashSet<u32>,
    heads: &mut BTreeSet<u32>,
) {
    if visiting.contains(&ty_id) {
        heads.insert(ty_id);
        return;
    }
    if !visited.insert(ty_id) {
        return;
    }
    visiting.insert(ty_id);
    match &mt.types[ty_id as usize] {
        Type::Number
        | Type::String
        | Type::Boolean
        | Type::Null
        | Type::Undefined
        | Type::Set
        | Type::Literal(_) => {}
        Type::Array(elem) | Type::Map(elem) => find_cycles(mt, *elem, visiting, visited, heads),
        Type::Tuple(elems) => elems
            .iter()
            .for_each(|&e| find_cycles(mt, e, visiting, visited, heads)),
        Type::Object(obj) => obj
            .fields
            .iter()
            .map(|f| f.ty)
            .chain(obj.rest)
            .for_each(|ty| find_cycles(mt, ty, visiting, visited, heads)),
        Type::Union(members) => members
            .iter()
            .for_each(|m| find_cycles(mt, m.ty, visiting, visited, heads)),
    }
    visiting.remove(&ty_id);
}

fn resolves_to_object(mt: &MessageType, ty_id: u32, visiting: &mut HashSet<u32>) -> bool {
    match &mt.types[ty_id as usize] {
        Type::Object(_) => true,
        Type::Union(members) => {
            if !visiting.insert(ty_id) {
                return true;
            }
            let kept: Vec<u32> = members
                .iter()
                .map(|m| m.ty)
                .filter(|&id| !matches!(mt.types[id as usize], Type::Undefined))
                .collect();
            let ok =
                !kept.is_empty() && kept.iter().all(|&id| resolves_to_object(mt, id, visiting));
            visiting.remove(&ty_id);
            ok
        }
        _ => false,
    }
}

fn render_literal(lit: &Literal) -> String {
    match lit {
        Literal::Number(n) if n.is_finite() => {
            format!(r#"{{"const":{}}}"#, tts::engine::number::format_f64(*n))
        }
        Literal::Number(_) => r#"{"not":{}}"#.into(),
        Literal::Text(units) => format!(
            r#"{{"const":{}}}"#,
            quoted(&String::from_utf16_lossy(units))
        ),
        Literal::Bool(b) => format!(r#"{{"const":{b}}}"#),
        Literal::Null => r#"{"type":"null"}"#.into(),
    }
}

fn render_union(
    mt: &MessageType,
    names: &Names,
    defs: &BTreeMap<u32, String>,
    many: &[u32],
    tail: &str,
    is_root: bool,
) -> String {
    let parts: Vec<_> = many
        .iter()
        .map(|&id| render_type(mt, names, defs, id, None, None, false))
        .collect();
    let obj_prefix = if is_root
        && many
            .iter()
            .all(|&id| resolves_to_object(mt, id, &mut HashSet::new()))
    {
        r#""type":"object","#
    } else {
        ""
    };
    format!(r#"{{{obj_prefix}"anyOf":[{}]{tail}}}"#, parts.join(","))
}

fn render_type(
    mt: &MessageType,
    names: &Names,
    defs: &BTreeMap<u32, String>,
    ty_id: u32,
    expanding: Option<u32>,
    extra_tail: Option<&str>,
    is_root: bool,
) -> String {
    if expanding != Some(ty_id)
        && let Some(def_name) = defs.get(&ty_id)
    {
        return match extra_tail {
            Some(tail) => format!(r##"{{"$ref":"#/$defs/{def_name}",{tail}}}"##),
            None => format!(r##"{{"$ref":"#/$defs/{def_name}"}}"##),
        };
    }
    let tail = extra_tail.map_or(String::new(), |t| format!(",{t}"));
    match &mt.types[ty_id as usize] {
        Type::Number => format!(r#"{{"type":"number"{tail}}}"#),
        Type::String => format!(r#"{{"type":"string"{tail}}}"#),
        Type::Boolean => format!(r#"{{"type":"boolean"{tail}}}"#),
        Type::Null => format!(r#"{{"type":"null"{tail}}}"#),
        Type::Undefined | Type::Map(_) | Type::Set => format!(r#"{{"not":{{}}{tail}}}"#),
        Type::Literal(lit) => {
            let base = render_literal(lit);
            extra_tail.map_or(base.clone(), |t| {
                format!("{},{t}}}", &base[..base.len() - 1])
            })
        }
        Type::Array(elem) => format!(
            r#"{{"type":"array","items":{}{tail}}}"#,
            render_type(mt, names, defs, *elem, None, None, false)
        ),
        Type::Tuple(elems) if elems.is_empty() => {
            format!(r#"{{"type":"array","minItems":0,"maxItems":0{tail}}}"#)
        }
        Type::Tuple(elems) => {
            let items: Vec<_> = elems
                .iter()
                .map(|&e| render_type(mt, names, defs, e, None, None, false))
                .collect();
            let n = elems.len();
            format!(
                r#"{{"type":"array","prefixItems":[{}],"items":false,"minItems":{n},"maxItems":{n}{tail}}}"#,
                items.join(",")
            )
        }
        Type::Object(obj) => {
            let (mut props, mut req) = (Vec::with_capacity(obj.fields.len()), Vec::new());
            for f in obj.fields.iter() {
                let key = quoted(&String::from_utf16_lossy(names.units(f.key)));
                props.push(format!(
                    "{key}:{}",
                    render_type(mt, names, defs, f.ty, None, None, false)
                ));
                if !f.optional {
                    req.push(key);
                }
            }
            format!(
                r#"{{"type":"object","properties":{{{}}},"required":[{}],"additionalProperties":false{tail}}}"#,
                props.join(","),
                req.join(",")
            )
        }
        Type::Union(members) => {
            let kept: Vec<u32> = members
                .iter()
                .map(|m| m.ty)
                .filter(|&id| !matches!(mt.types[id as usize], Type::Undefined))
                .collect();
            match kept.as_slice() {
                [] => format!(r#"{{"not":{{}}{tail}}}"#),
                [only] => render_type(mt, names, defs, *only, None, extra_tail, is_root),
                many => render_union(mt, names, defs, many, &tail, is_root),
            }
        }
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn matches_export_function_handle(rest: &str) -> bool {
    fn strip_kw<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
        let tail = s.strip_prefix(kw)?;
        let t = tail.trim_start();
        (t.len() < tail.len()).then_some(t)
    }
    let Some(after_exp) = strip_kw(rest, "export") else {
        return false;
    };
    let before_fn = strip_kw(after_exp, "async").unwrap_or(after_exp);
    strip_kw(before_fn, "function")
        .and_then(|s| s.strip_prefix("handle"))
        .and_then(|s| s.chars().next())
        .is_some_and(|c| c == '(' || c.is_whitespace())
}

fn clean_jsdoc(inner: &str) -> Option<String> {
    let joined: String = inner
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let body = trimmed.strip_prefix('*').map_or(trimmed, str::trim);
            let words: Vec<&str> = body.split_whitespace().collect();
            (!words.is_empty()).then(|| words.join(" "))
        })
        .collect::<Vec<_>>()
        .join(" ");
    if joined.is_empty() {
        return None;
    }
    if joined.len() <= 512 {
        return Some(joined);
    }
    let mut end = 512;
    while !joined.is_char_boundary(end) {
        end -= 1;
    }
    let clamped = joined[..end].trim_end().to_string();
    (!clamped.is_empty()).then_some(clamped)
}

pub fn extract_handle_jsdoc(source: &str) -> Option<String> {
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut pending_jsdoc: Option<&str> = None;

    while i < bytes.len() {
        let ch = source[i..].chars().next()?;
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if source[i..].starts_with("//") {
            pending_jsdoc = None;
            match source[i + 2..].find('\n') {
                Some(nl) => i += 2 + nl + 1,
                None => break,
            }
            continue;
        }
        if source[i..].starts_with("/*") {
            let Some(rel_end) = source[i + 2..].find("*/") else {
                break;
            };
            let close_at = i + 2 + rel_end;
            if source[i..].starts_with("/**") && close_at >= i + 3 {
                pending_jsdoc = Some(&source[i + 3..close_at]);
            } else {
                pending_jsdoc = None;
            }
            i = close_at + 2;
            continue;
        }
        if matches!(ch, '"' | '\'' | '`') {
            pending_jsdoc = None;
            let quote = ch;
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                let c = source[i..].chars().next()?;
                i += c.len_utf8();
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == quote {
                    break;
                }
            }
            continue;
        }
        let at_word_start = i == 0 || !is_ident_byte(bytes[i - 1]);
        if at_word_start && matches_export_function_handle(&source[i..]) {
            return pending_jsdoc.and_then(clean_jsdoc);
        }
        pending_jsdoc = None;
        if is_ident_byte(bytes[i]) {
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
        } else {
            i += ch.len_utf8();
        }
    }
    None
}

#[cfg(test)]
pub fn schema_for_source(source: &str, shown: &str) -> Result<String, String> {
    let mut names = Names::default();
    let program = compile(source, &mut names).map_err(|refusal| {
        format!(
            "{shown}:{}:{}: {}",
            refusal.line, refusal.column, refusal.message
        )
    })?;
    schema_for_program(&program, &names, shown)
}

pub fn schema_for_file(path: &Path) -> Result<String, String> {
    let mut names = Names::default();
    let shown = path.display().to_string();
    let program = compile_file(path, &mut names)?;
    schema_for_program(&program, &names, &shown)
}

fn schema_for_program(
    program: &tts_kernel::bytecode::Program,
    names: &Names,
    shown: &str,
) -> Result<String, String> {
    let mt = &program.message;
    let caller_tys = extract_caller_members(mt, names).ok_or_else(|| {
        format!(r#"{shown}: message type has no {{ from: "caller"; msg: <T> }} member"#)
    })?;

    let mut heads = BTreeSet::new();
    let (mut visiting, mut visited) = (HashSet::new(), HashSet::new());
    for &ty_id in &caller_tys {
        find_cycles(mt, ty_id, &mut visiting, &mut visited, &mut heads);
    }
    if visited
        .iter()
        .any(|&id| matches!(&mt.types[id as usize], Type::Object(obj) if obj.rest.is_some()))
    {
        return Err(format!(
            "{shown}: MCP caller input requires closed object types"
        ));
    }
    let defs: BTreeMap<u32, String> = heads
        .iter()
        .enumerate()
        .map(|(idx, &id)| (id, format!("t{idx}")))
        .collect();

    let defs_tail = (!defs.is_empty()).then(|| {
        let entries: Vec<String> = defs
            .iter()
            .map(|(&id, name)| {
                let body = render_type(mt, names, &defs, id, Some(id), None, false);
                format!(r#""{name}":{body}"#)
            })
            .collect();
        format!(r#""$defs":{{{}}}"#, entries.join(","))
    });

    let kept: Vec<u32> = caller_tys
        .into_iter()
        .filter(|&id| !matches!(mt.types[id as usize], Type::Undefined))
        .collect();
    let schema = match kept.as_slice() {
        [] => match &defs_tail {
            Some(tail) => format!(r#"{{"not":{{}},{tail}}}"#),
            None => r#"{"not":{}}"#.to_string(),
        },
        [only] => render_type(
            mt,
            names,
            &defs,
            *only,
            Some(*only),
            defs_tail.as_deref(),
            true,
        ),
        many => {
            let tail = defs_tail
                .as_deref()
                .map_or(String::new(), |t| format!(",{t}"));
            render_union(mt, names, &defs, many, &tail, true)
        }
    };
    Ok(schema)
}

pub fn build_tools_json(manifest: &Manifest) -> Result<String, String> {
    let mut cache: HashMap<PathBuf, (String, Option<String>)> = HashMap::new();
    let mut tools = Vec::with_capacity(manifest.processes.len());
    for process in &manifest.processes {
        let (schema, jsdoc) = if let Some(existing) = cache.get(&process.program) {
            existing.clone()
        } else {
            let built = schema_for_file(&process.program)?;
            let doc = fs::read_to_string(&process.program)
                .ok()
                .and_then(|src| extract_handle_jsdoc(&src));
            cache.insert(process.program.clone(), (built.clone(), doc.clone()));
            (built, doc)
        };
        let desc = process.description.as_deref().or(jsdoc.as_deref());
        let entry = match desc {
            Some(d) => format!(
                r#"{{"name":{},"description":{},"inputSchema":{schema}}}"#,
                quoted(&process.name),
                quoted(d)
            ),
            None => format!(
                r#"{{"name":{},"inputSchema":{schema}}}"#,
                quoted(&process.name)
            ),
        };
        tools.push(entry);
    }
    Ok(format!("[{}]", tools.join(",")))
}

#[cfg(test)]
mod tests {
    use tts::compiler::compile;
    use tts_kernel::message::{Field, Literal, Member, MessageType, Object, Type};
    use tts_kernel::names::Names;

    use super::{extract_handle_jsdoc, schema_for_program, schema_for_source};

    #[test]
    fn derives_closed_schemas_with_root_object_type_unions_tuples_and_recursive_defs() {
        let recursive = r#"
type Tree = { value: number; label?: string; children: Tree[]; pair: [string, boolean] };
type Cmd = { op: "put"; tree: Tree } | { op: "clear" };
type In =
  | { from: "caller"; msg: Cmd }
  | { from: "box"; tag: number; ok: number };
export const start = 0;
export function handle(state: number, msg: In) {
  return [state, { reply: msg }];
}
"#;
        let schema = schema_for_source(recursive, "tree.ts").unwrap();
        assert!(
            schema.starts_with(r#"{"type":"object","anyOf":["#),
            "{schema}"
        );
        assert!(
            schema.contains(r#""additionalProperties":false"#),
            "{schema}"
        );
        assert!(schema.contains(r##""$ref":"#/$defs/t0""##), "{schema}");
        assert!(schema.contains(r#""$defs":{"t0":"#), "{schema}");
        assert!(
            schema.contains(r#""prefixItems":[{"type":"string"},{"type":"boolean"}]"#),
            "{schema}"
        );
        assert!(schema.contains(r#""const":"put""#), "{schema}");

        // Multiple `{ from: "caller"; msg: ... }` object members in `MessageType` also emit root `"type":"object"`.
        let mut names = Names::default();
        let mut prog = compile(
            r#"export const start = 0; export function handle(s: number, m: { from: "caller"; msg: { a: number; b?: string } }) { return [s, m]; }"#,
            &mut names,
        )
        .unwrap();
        let from_k = names.intern(&"from".encode_utf16().collect::<Vec<_>>());
        let msg_k = names.intern(&"msg".encode_utf16().collect::<Vec<_>>());
        let k_a = names.intern(&"a".encode_utf16().collect::<Vec<_>>());
        let k_b = names.intern(&"b".encode_utf16().collect::<Vec<_>>());
        let obj_of = |fields: Vec<Field>| {
            let required = fields.iter().filter(|f| !f.optional).count();
            Type::Object(Object {
                fields: fields.into_boxed_slice(),
                by_key: Box::new([]),
                required,
                rest: None,
            })
        };
        let caller_lit = Literal::Text(
            "caller"
                .encode_utf16()
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        prog.message = MessageType {
            root: 5,
            types: vec![
                Type::Literal(caller_lit),
                Type::Number,
                Type::String,
                obj_of(vec![Field {
                    key: k_a,
                    optional: false,
                    ty: 1,
                }]),
                obj_of(vec![Field {
                    key: k_b,
                    optional: false,
                    ty: 2,
                }]),
                Type::Union(
                    vec![
                        Member {
                            ty: 6,
                            tags: Box::new([]),
                        },
                        Member {
                            ty: 7,
                            tags: Box::new([]),
                        },
                    ]
                    .into_boxed_slice(),
                ),
                obj_of(vec![
                    Field {
                        key: from_k,
                        optional: false,
                        ty: 0,
                    },
                    Field {
                        key: msg_k,
                        optional: false,
                        ty: 3,
                    },
                ]),
                obj_of(vec![
                    Field {
                        key: from_k,
                        optional: false,
                        ty: 0,
                    },
                    Field {
                        key: msg_k,
                        optional: false,
                        ty: 4,
                    },
                ]),
            ],
        };
        let multi_schema = schema_for_program(&prog, &names, "multi.ts").unwrap();
        assert!(
            multi_schema.starts_with(r#"{"type":"object","anyOf":["#),
            "{multi_schema}"
        );

        // Non-object and mixed schemas remain backward-compatible (no root `"type":"object"`).
        let prim_union = r#"
type In = { from: "caller"; msg: number | string };
export const start = 0;
export function handle(state: number, msg: In) {
  return [state, { reply: msg }];
}
"#;
        let prim_schema = schema_for_source(prim_union, "prim.ts").unwrap();
        assert_eq!(
            prim_schema,
            r#"{"anyOf":[{"type":"number"},{"type":"string"}]}"#
        );

        let mixed = r#"
type In = { from: "caller"; msg: { a: number } | string };
export const start = 0;
export function handle(state: number, msg: In) {
  return [state, { reply: msg }];
}
"#;
        let mixed_schema = schema_for_source(mixed, "mixed.ts").unwrap();
        assert!(mixed_schema.starts_with(r#"{"anyOf":["#), "{mixed_schema}");

        let no_caller = r#"
type In = { from: "box"; tag: number; ok: number };
export const start = 0;
export function handle(state: number, msg: In) {
  return [state, { reply: state }];
}
"#;
        assert!(schema_for_source(no_caller, "none.ts").is_err());
    }

    #[test]
    fn extracts_leading_handle_jsdoc_and_ignores_unrelated_comments_or_strings() {
        let with_jsdoc = r#"
/** Helper doc */
function helper() { return 1; }

/**
 * Triage tasks and SLA reminders.
 *   Routes per-project boards.
 */
export function handle(state: number, msg: number) {
  return [state, msg];
}
"#;
        assert_eq!(
            extract_handle_jsdoc(with_jsdoc).as_deref(),
            Some("Triage tasks and SLA reminders. Routes per-project boards.")
        );

        let helper_only = r#"
/** Helper doc that must NOT leak onto handle */
function helper() { return 1; }
const fake = "/** fake */\nexport function handle(s, m) {}";
export function handle(state: number, msg: number) {
  return [state, helper()];
}
"#;
        assert_eq!(extract_handle_jsdoc(helper_only), None);

        let empty_jsdoc =
            "/**   \n *  \n */\nexport function handle(s: number, m: number) { return [s, m]; }";
        assert_eq!(extract_handle_jsdoc(empty_jsdoc), None);

        let long_doc = format!(
            "/** {}é */\nexport function handle(s: number, m: number) {{ return [s, m]; }}",
            "a".repeat(511)
        );
        let clamped = extract_handle_jsdoc(&long_doc).unwrap();
        assert!(clamped.len() <= 512);
        assert_eq!(clamped.len(), 511);
    }
}
