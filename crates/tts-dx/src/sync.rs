use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use tts_engine::compiler::{
    meta::{ProgramMeta, ShapeKind, ShapeSchema},
    metadata_with_generated_caps,
};
use tts_engine::sim::manifest_spec::{ActorSpec, load_manifest_spec};
use tts_kernel::crypto::sha256_hex;
use tts_kernel::message::Literal;

pub(crate) fn ts_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn pascal(name: &str) -> String {
    let mut out = String::new();
    let mut upper = true;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            if upper {
                out.extend(ch.to_uppercase());
            } else {
                out.push(ch);
            }
            upper = false;
        } else {
            upper = true;
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, 'A');
    }
    out
}

fn pascal_names(actors: &[&ActorSpec]) -> BTreeMap<String, String> {
    let mut used = BTreeSet::new();
    let mut out = BTreeMap::new();
    for actor in actors {
        let base = pascal(&actor.name);
        let mut name = base.clone();
        for n in 2.. {
            if used.insert(name.clone()) {
                break;
            }
            name = format!("{base}{n}");
        }
        out.insert(actor.name.clone(), name);
    }
    out
}

pub(crate) fn union_literals(values: &[String]) -> String {
    values
        .iter()
        .map(|v| ts_string(v))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(" | ")
}

pub(crate) fn peer_target(value: &str) -> String {
    value.strip_suffix(":*").map_or_else(
        || ts_string(value),
        |pool| {
            let escaped = pool
                .replace('\\', "\\\\")
                .replace('`', "\\`")
                .replace("${", "\\${");
            format!("`{escaped}:${{string}}`")
        },
    )
}

fn branches(schema: &ShapeSchema, id: u32) -> &[u32] {
    match &schema.nodes[id as usize].kind {
        ShapeKind::Union(items) => items,
        _ => &[],
    }
}

fn field(schema: &ShapeSchema, id: u32, name: &str) -> Option<u32> {
    let ShapeKind::Object { fields, .. } = &schema.nodes[id as usize].kind else {
        return None;
    };
    fields
        .iter()
        .find(|field| field.name == name)
        .map(|field| field.ty)
}

fn render_shape(schema: &ShapeSchema, id: u32, aliases: &str, used: &mut BTreeSet<u32>) -> String {
    let node = &schema.nodes[id as usize];
    let mut child = |id| {
        used.insert(id);
        format!("{aliases}{id}")
    };
    let mut ty = match &node.kind {
        ShapeKind::Any => "unknown".into(),
        ShapeKind::Number => "number".into(),
        ShapeKind::String => "string".into(),
        ShapeKind::Boolean => "boolean".into(),
        ShapeKind::Null | ShapeKind::Literal(Literal::Null) => "null".into(),
        ShapeKind::Undefined => "undefined".into(),
        ShapeKind::Literal(Literal::Bool(value)) => value.to_string(),
        ShapeKind::Literal(Literal::Number(value)) => value.to_string(),
        ShapeKind::Literal(Literal::Text(value)) => ts_string(&String::from_utf16_lossy(value)),
        ShapeKind::Array(item) => format!("{}[]", child(*item)),
        ShapeKind::Map(item) => format!("Map<string, {}>", child(*item)),
        ShapeKind::Set(item) => format!("Set<{}>", child(*item)),
        ShapeKind::Tuple(items) => format!(
            "[{}]",
            items
                .iter()
                .map(|&id| child(id))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        ShapeKind::Union(items) => items
            .iter()
            .map(|&id| child(id))
            .collect::<Vec<_>>()
            .join(" | "),
        ShapeKind::Object { fields, rest } => {
            let mut out = String::from("{ ");
            for field in fields {
                out.push_str(&format!(
                    "readonly {}{}: {}; ",
                    ts_string(&field.name),
                    if field.optional { "?" } else { "" },
                    child(field.ty)
                ));
            }
            if let Some(rest) = rest {
                out.push_str(&format!("[key: string]: {}; ", child(*rest)));
            }
            out.push('}');
            out
        }
    };
    for label in &node.labels {
        ty = format!("({ty}) & {{ readonly __label?: {} }}", ts_string(label));
    }
    ty
}

fn export_shape(out: &mut String, schema: &ShapeSchema, name: &str, roots: BTreeSet<u32>) {
    let aliases = format!("{name}Shape");
    let types = roots
        .iter()
        .map(|id| format!("{aliases}{id}"))
        .collect::<Vec<_>>();
    out.push_str(&format!("export type {name} = {};\n", types.join(" | ")));
    let mut pending = roots;
    let mut done = BTreeSet::new();
    while let Some(id) = pending.pop_first() {
        if done.insert(id) {
            let ty = render_shape(schema, id, &aliases, &mut pending);
            out.push_str(&format!("type {aliases}{id} = {ty};\n"));
        }
    }
}

fn peer_types(out: &mut String, meta: &ProgramMeta, name: &str) -> bool {
    let msg = &meta.msg_schema;
    let request: BTreeSet<_> = [msg.root]
        .into_iter()
        .chain(branches(msg, msg.root).iter().copied())
        .filter(|&id| {
            field(msg, id, "from").is_some_and(|from| {
                matches!(&msg.nodes[from as usize].kind, ShapeKind::Literal(Literal::Text(text))
                if text.iter().copied().eq("peer".encode_utf16()))
            })
        })
        .filter_map(|id| field(msg, id, "msg"))
        .filter(|&id| !matches!(msg.nodes[id as usize].kind, ShapeKind::Any))
        .collect();
    let output = &meta.out_schema;
    let reply: BTreeSet<_> = [output.root]
        .into_iter()
        .chain(branches(output, output.root).iter().copied())
        .filter_map(|id| match &output.nodes[id as usize].kind {
            ShapeKind::Tuple(items) => items.get(1).copied(),
            _ => None,
        })
        .flat_map(|id| [id].into_iter().chain(branches(output, id).iter().copied()))
        .flat_map(|id| {
            ["reply", "stop"]
                .into_iter()
                .filter_map(move |key| field(output, id, key))
        })
        .filter(|&id| !matches!(output.nodes[id as usize].kind, ShapeKind::Any))
        .collect();
    if request.is_empty() || reply.is_empty() {
        return false;
    }
    export_shape(out, msg, &format!("{name}PeerRequest"), request);
    export_shape(out, output, &format!("{name}PeerReply"), reply);
    true
}

fn shared_types(hash: &str) -> String {
    format!(
        "export const TTS_MANIFEST_SHA256 = {hash};\n\
export type ListenHeader = [string, string];\n\
export interface ListenInText {{ readonly from: \"listen\"; readonly listener: string; readonly method: \"GET\" | \"POST\" | \"PUT\" | \"PATCH\" | \"DELETE\" | \"HEAD\"; readonly path: string; readonly headers: ListenHeader[]; readonly body: string; }}\n\
export interface HttpTextOut {{ readonly status: number; readonly headers: ListenHeader[]; readonly body: string; }}\n\
export type KvOk = {{ readonly value: string | null }} | {{ readonly existed: boolean }} | {{ readonly inserted: boolean; readonly current: string }} | {{ readonly swapped: boolean; readonly current: string | null }} | {{ readonly keys: string[]; readonly entries?: [string, string][] }};\n\
export type KvAns = {{ readonly ok: KvOk }} | {{ readonly error: string }};\n\
export type CryptoKeylessReq = {{ readonly op: \"sha256\"; readonly data: string }} | {{ readonly op: \"ctEqual\"; readonly a: string; readonly b: string }};\n\
export type CryptoAns = {{ readonly ok: {{ readonly hex: string; readonly base64: string }} | {{ readonly valid: boolean }} }} | {{ readonly error: string }};\n\
export type HttpJson = null | boolean | number | string | HttpJson[] | {{ [key: string]: HttpJson }};\n\
export type HttpCapAns = {{ readonly ok: {{ readonly status: number; readonly headers: ListenHeader[]; readonly body: HttpJson }} }} | {{ readonly error: string }};\n\
export type TimerAns = {{ readonly ok: true }} | {{ readonly error: string }};\n\
export type BoxTextAns = {{ readonly ok: string }} | {{ readonly error: string; readonly code?: string; readonly text?: string }};\n\
export type PeerTextAns = {{ readonly ok: string }} | {{ readonly error: string }};\n",
        hash = ts_string(hash)
    )
}

fn capability_lines(
    actor: &ActorSpec,
    name: &str,
    peers: &BTreeMap<String, String>,
    out: &mut String,
) {
    if !actor.http.is_empty() {
        let ty = union_literals(&actor.http);
        out.push_str(&format!("export type {name}HttpOrigin = {ty};\n"));
    }
    if !actor.kv.is_empty() {
        let ty = union_literals(&actor.kv);
        out.push_str(&format!("export type {name}KvStore = {ty};\n"));
        out.push_str(&format!("export type {name}KvReq =\n  | {{ readonly store: {name}KvStore; readonly op: \"get\" | \"delete\"; readonly key: string }}\n  | {{ readonly store: {name}KvStore; readonly op: \"put\" | \"putIfAbsent\"; readonly key: string; readonly value: string; readonly ttlMs?: number }}\n  | {{ readonly store: {name}KvStore; readonly op: \"cas\"; readonly key: string; readonly expected: string | null; readonly value: string; readonly ttlMs?: number }}\n  | {{ readonly store: {name}KvStore; readonly op: \"list\"; readonly prefix?: string; readonly limit?: number; readonly includeValues?: boolean }};\n"));
    }
    if !actor.crypto.is_empty() {
        let ty = union_literals(&actor.crypto);
        out.push_str(&format!("export type {name}CryptoKey = {ty};\n"));
    }
    if !actor.boxes.is_empty() {
        let ty = union_literals(&actor.boxes);
        out.push_str(&format!("export type {name}BoxName = {ty};\n"));
    }
    if !actor.peers.is_empty() {
        let ty = actor
            .peers
            .iter()
            .map(|p| peer_target(p))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(" | ");
        out.push_str(&format!("export type {name}PeerTarget = {ty};\n"));
    }
    let mut methods = String::new();
    if !actor.http.is_empty() {
        methods.push_str(&format!("  http(req: {{ readonly origin: {name}HttpOrigin; readonly method: \"GET\" | \"POST\" | \"PUT\" | \"PATCH\" | \"DELETE\" | \"HEAD\"; readonly path: string; readonly headers?: ListenHeader[]; readonly body?: string; readonly bodyBase64?: string; readonly json?: HttpJson; readonly parse?: \"text\" | \"json\" | \"base64\" }}): Promise<HttpCapAns>;\n"));
    }
    if !actor.kv.is_empty() {
        methods.push_str(&format!("  kv(req: {name}KvReq): Promise<KvAns>;\n"));
    }
    methods.push_str("  crypto(req: CryptoKeylessReq");
    if !actor.crypto.is_empty() {
        methods.push_str(&format!(" | {{ readonly op: \"hmacSign\"; readonly key: {name}CryptoKey; readonly data: string }} | {{ readonly op: \"hmacVerify\"; readonly key: {name}CryptoKey; readonly data: string; readonly signature: string; readonly encoding?: \"hex\" | \"base64\" }}"));
    }
    methods.push_str("): Promise<CryptoAns>;\n");
    if actor.timer {
        methods.push_str("  timer(afterMs: number): Promise<TimerAns>;\n");
    }
    if !actor.boxes.is_empty() {
        methods.push_str(&format!(
            "  ask(box: {name}BoxName, fn: string, args: string[]): Promise<BoxTextAns>;\n"
        ));
    }
    for target in actor.peers.iter().collect::<BTreeSet<_>>() {
        let to = peer_target(target);
        if let Some(peer) = peers.get(target) {
            methods.push_str(&format!(
                "  peer(to: {to}, msg: {peer}PeerRequest): Promise<{{ readonly ok: {peer}PeerReply }} | {{ readonly error: string }}>;\n"
            ));
        } else {
            methods.push_str(&format!(
                "  peer(to: {to}, msg: string): Promise<PeerTextAns>;\n"
            ));
        }
    }
    out.push_str(&format!("export interface {name}Caps {{\n{methods}}}\n"));
}

pub fn render_manifest(path: &Path) -> Result<(String, PathBuf), String> {
    let spec = load_manifest_spec(path)?;
    let hash = sha256_hex(&spec.raw_bytes);
    let base = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let default_out = base.join(".tts/caps.ts");
    let caps_path = fs::canonicalize(base)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .join(".tts/caps.ts");
    let mut actors = spec.actors.iter().collect::<Vec<_>>();
    actors.sort_by(|a, b| a.name.cmp(&b.name));
    let names = pascal_names(&actors);
    let targets: BTreeSet<_> = actors
        .iter()
        .flat_map(|actor| actor.peers.iter().cloned())
        .collect();
    let mut pending = actors
        .iter()
        .filter_map(|&actor| {
            let target = if actor.is_pool {
                format!("{}:*", actor.name)
            } else {
                actor.name.clone()
            };
            targets.contains(&target).then_some((actor, target))
        })
        .collect::<Vec<_>>();
    let mut shapes = BTreeMap::<_, String>::new();
    let mut peers = BTreeMap::new();
    loop {
        let mut out = shared_types(&hash);
        for shape in shapes.values() {
            out.push_str(shape);
        }
        for actor in &actors {
            capability_lines(actor, &names[&actor.name], &peers, &mut out);
        }
        if pending.is_empty() {
            return Ok((out, default_out));
        }
        // Bootstrap from manifest grants, never from a previous sync. An actor
        // importing another target's generated types can resolve on a later pass.
        let before = pending.len();
        let mut failure = None;
        pending.retain(|(actor, target)| {
            match metadata_with_generated_caps(&actor.program, &caps_path, &out) {
                Ok(meta) => {
                    let name = &names[&actor.name];
                    let mut shape = String::new();
                    if peer_types(&mut shape, &meta, name) {
                        shapes.insert(&actor.name, shape);
                        peers.insert(target.clone(), name.clone());
                    }
                    false
                }
                Err(err) => {
                    failure.get_or_insert(err);
                    true
                }
            }
        });
        if pending.len() == before {
            return Err(failure.unwrap());
        }
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("ts.tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Generates deterministic `.tts/caps.ts` beside `manifest` atomically.
pub fn sync_manifest_file(manifest: &Path) -> Result<(), String> {
    let (rendered, default_path) = render_manifest(manifest)?;
    write_atomic(&default_path, rendered.as_bytes())
}

pub fn cli(arguments: &[OsString]) -> i32 {
    let mut check = false;
    let mut out_path: Option<PathBuf> = None;
    let mut manifest: Option<PathBuf> = None;
    for arg in arguments {
        let Some(text) = arg.to_str() else {
            eprintln!("tts-box: invalid non-UTF-8 argument");
            return 2;
        };
        if text == "--check" && !check {
            check = true;
        } else if let Some(value) = text.strip_prefix("--out=") {
            if out_path.is_some() || value.is_empty() {
                eprintln!("tts-box: duplicate or empty --out");
                return 2;
            }
            out_path = Some(PathBuf::from(value));
        } else if text.starts_with("--") || manifest.is_some() {
            eprintln!("usage: tts-box sync [--check] [--out=<path>] <manifest>");
            return 2;
        } else {
            manifest = Some(PathBuf::from(text));
        }
    }
    let Some(manifest) = manifest else {
        eprintln!("usage: tts-box sync [--check] [--out=<path>] <manifest>");
        return 2;
    };
    let (rendered, default_path) = match render_manifest(&manifest) {
        Ok(ok) => ok,
        Err(err) => {
            eprintln!("{err}");
            return 2;
        }
    };
    let out = out_path.unwrap_or(default_path);
    if check {
        return match fs::read(&out) {
            Ok(existing) if existing == rendered.as_bytes() => 0,
            Ok(_) => {
                eprintln!("{} is out of date", out.display());
                1
            }
            Err(_) => {
                eprintln!("{} is missing", out.display());
                1
            }
        };
    }
    if let Err(err) = write_atomic(&out, rendered.as_bytes()) {
        eprintln!("{err}");
        return 2;
    }
    0
}
