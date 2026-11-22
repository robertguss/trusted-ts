//! Model Context Protocol (`tts-box mcp`) schema derivation and JSON-RPC framing (`contract/boxes.md` §7).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[cfg(test)]
use tts::compiler::compile;
use tts::compiler::compile_file;
use tts_kernel::message::{Literal, MessageType, Object, Type};
use tts_kernel::names::Names;

use super::json::quoted;
use super::manifest::Manifest;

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
        | Type::Literal(_) => {}
        Type::Array(elem) => find_cycles(mt, *elem, visiting, visited, heads),
        Type::Tuple(elems) => {
            for &elem in elems.iter() {
                find_cycles(mt, elem, visiting, visited, heads);
            }
        }
        Type::Object(obj) => {
            for field in obj.fields.iter() {
                find_cycles(mt, field.ty, visiting, visited, heads);
            }
        }
        Type::Union(members) => {
            for member in members.iter() {
                find_cycles(mt, member.ty, visiting, visited, heads);
            }
        }
    }
    visiting.remove(&ty_id);
}

fn render_literal(lit: &Literal) -> String {
    match lit {
        Literal::Number(n) if n.is_finite() => {
            let mut buf = ryu_js::Buffer::new();
            format!(r#"{{"const":{}}}"#, buf.format(*n))
        }
        Literal::Number(_) => r#"{"not":{}}"#.to_string(),
        Literal::Text(units) => {
            let text = String::from_utf16_lossy(units);
            format!(r#"{{"const":{}}}"#, quoted(&text))
        }
        Literal::Bool(b) => format!(r#"{{"const":{b}}}"#),
        Literal::Null => r#"{"type":"null"}"#.to_string(),
    }
}

fn render_type(
    mt: &MessageType,
    names: &Names,
    defs: &BTreeMap<u32, String>,
    ty_id: u32,
    expanding: Option<u32>,
    extra_tail: Option<&str>,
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
        Type::Undefined => format!(r#"{{"not":{{}}{tail}}}"#),
        Type::Literal(lit) => {
            let base = render_literal(lit);
            match extra_tail {
                Some(t) => format!("{},{t}}}", &base[..base.len() - 1]),
                None => base,
            }
        }
        Type::Array(elem) => {
            let item = render_type(mt, names, defs, *elem, None, None);
            format!(r#"{{"type":"array","items":{item}{tail}}}"#)
        }
        Type::Tuple(elems) => {
            if elems.is_empty() {
                format!(r#"{{"type":"array","minItems":0,"maxItems":0{tail}}}"#)
            } else {
                let items: Vec<String> = elems
                    .iter()
                    .map(|&e| render_type(mt, names, defs, e, None, None))
                    .collect();
                let n = elems.len();
                format!(
                    r#"{{"type":"array","prefixItems":[{}],"items":false,"minItems":{n},"maxItems":{n}{tail}}}"#,
                    items.join(",")
                )
            }
        }
        Type::Object(obj) => {
            let mut props = Vec::with_capacity(obj.fields.len());
            let mut req = Vec::new();
            for field in obj.fields.iter() {
                let key = String::from_utf16_lossy(names.units(field.key));
                let val = render_type(mt, names, defs, field.ty, None, None);
                props.push(format!("{}:{val}", quoted(&key)));
                if !field.optional {
                    req.push(quoted(&key));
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
                [only] => render_type(mt, names, defs, *only, None, extra_tail),
                many => {
                    let parts: Vec<String> = many
                        .iter()
                        .map(|&id| render_type(mt, names, defs, id, None, None))
                        .collect();
                    format!(r#"{{"anyOf":[{}]{tail}}}"#, parts.join(","))
                }
            }
        }
    }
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
    let defs: BTreeMap<u32, String> = heads
        .iter()
        .enumerate()
        .map(|(idx, &id)| (id, format!("t{idx}")))
        .collect();

    let defs_tail = (!defs.is_empty()).then(|| {
        let entries: Vec<String> = defs
            .iter()
            .map(|(&id, name)| {
                let body = render_type(mt, names, &defs, id, Some(id), None);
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
        [only] => render_type(mt, names, &defs, *only, Some(*only), defs_tail.as_deref()),
        many => {
            let parts: Vec<String> = many
                .iter()
                .map(|&id| render_type(mt, names, &defs, id, None, None))
                .collect();
            match &defs_tail {
                Some(tail) => format!(r#"{{"anyOf":[{}],{tail}}}"#, parts.join(",")),
                None => format!(r#"{{"anyOf":[{}]}}"#, parts.join(",")),
            }
        }
    };
    Ok(schema)
}

pub fn build_tools_json(manifest: &Manifest) -> Result<String, String> {
    let mut cache: HashMap<PathBuf, String> = HashMap::new();
    let mut tools = Vec::with_capacity(manifest.processes.len());
    for process in &manifest.processes {
        let schema = if let Some(existing) = cache.get(&process.program) {
            existing.clone()
        } else {
            let built = schema_for_file(&process.program)?;
            cache.insert(process.program.clone(), built.clone());
            built
        };
        tools.push(format!(
            r#"{{"name":{},"inputSchema":{schema}}}"#,
            quoted(&process.name)
        ));
    }
    Ok(format!("[{}]", tools.join(",")))
}

#[cfg(test)]
mod tests {
    use super::schema_for_source;

    #[test]
    fn derives_closed_schemas_with_unions_tuples_and_recursive_defs() {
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

        let no_caller = r#"
type In = { from: "box"; tag: number; ok: number };
export const start = 0;
export function handle(state: number, msg: In) {
  return [state, { reply: state }];
}
"#;
        assert!(schema_for_source(no_caller, "none.ts").is_err());
    }
}
