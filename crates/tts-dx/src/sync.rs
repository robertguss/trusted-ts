use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use tts_engine::sim::manifest_spec::{ActorSpec, load_manifest_spec};
use tts_kernel::crypto::sha256_hex;

fn ts_string(value: &str) -> String {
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

fn union_literals(values: &[String], pool_string: bool) -> String {
    let mut values = values.to_vec();
    values.sort();
    values.dedup();
    if pool_string {
        return "string".to_string();
    }
    values
        .iter()
        .map(|v| ts_string(v))
        .collect::<Vec<_>>()
        .join(" | ")
}

fn shared_types(hash: &str) -> String {
    format!(
        "export const TTS_MANIFEST_SHA256 = {hash};\n\
export type ListenHeader = [string, string];\n\
export interface ListenInText {{ readonly from: \"listen\"; readonly listener: string; readonly method: \"GET\" | \"POST\" | \"PUT\" | \"PATCH\" | \"DELETE\" | \"HEAD\"; readonly path: string; readonly headers: ListenHeader[]; readonly body: string; }}\n\
export interface HttpTextOut {{ readonly status: number; readonly headers: ListenHeader[]; readonly body: string; }}\n\
export type KvOk = {{ readonly value: string | null }} | {{ readonly existed: boolean }} | {{ readonly inserted: boolean; readonly current: string }} | {{ readonly swapped: boolean; readonly current: string | null }} | {{ readonly keys: string[]; readonly entries?: [string, string][] }};\n\
export type KvAns = {{ readonly ok: KvOk }} | {{ readonly error: string }};\n\
export type CryptoAns = {{ readonly ok: {{ readonly hex?: string; readonly base64?: string; readonly valid?: boolean }} }} | {{ readonly error: string }};\n\
export type HttpJson = null | boolean | number | string | HttpJson[] | {{ [key: string]: HttpJson }};\n\
export type HttpCapAns = {{ readonly ok: {{ readonly status: number; readonly headers: ListenHeader[]; readonly body: HttpJson }} }} | {{ readonly error: string }};\n\
export type TimerAns = {{ readonly ok: true }} | {{ readonly error: string }};\n\
export type BoxTextAns = {{ readonly ok: string }} | {{ readonly error: string; readonly code?: string; readonly text?: string }};\n\
export type PeerTextAns = {{ readonly ok: string }} | {{ readonly error: string }};\n",
        hash = ts_string(hash)
    )
}

fn capability_lines(actor: &ActorSpec, name: &str, out: &mut String) {
    let mut granted = false;
    if !actor.http.is_empty() {
        let ty = union_literals(&actor.http, false);
        out.push_str(&format!("export type {name}HttpOrigin = {ty};\n"));
    }
    if !actor.kv.is_empty() {
        let ty = union_literals(&actor.kv, false);
        out.push_str(&format!("export type {name}KvStore = {ty};\n"));
        out.push_str(&format!("export type {name}KvReq =\n  | {{ readonly store: {name}KvStore; readonly op: \"get\" | \"delete\"; readonly key: string }}\n  | {{ readonly store: {name}KvStore; readonly op: \"put\" | \"putIfAbsent\"; readonly key: string; readonly value: string; readonly ttlMs?: number }}\n  | {{ readonly store: {name}KvStore; readonly op: \"cas\"; readonly key: string; readonly expected: string | null; readonly value: string; readonly ttlMs?: number }}\n  | {{ readonly store: {name}KvStore; readonly op: \"list\"; readonly prefix?: string; readonly limit?: number; readonly includeValues?: boolean }};\n"));
    }
    if !actor.crypto.is_empty() {
        let ty = union_literals(&actor.crypto, false);
        out.push_str(&format!("export type {name}CryptoKey = {ty};\n"));
    }
    if !actor.boxes.is_empty() {
        let ty = union_literals(&actor.boxes, false);
        out.push_str(&format!("export type {name}BoxName = {ty};\n"));
    }
    if !actor.peers.is_empty() {
        let pool = actor.peers.iter().any(|p| p.ends_with(":*"));
        let ty = union_literals(&actor.peers, pool);
        out.push_str(&format!("export type {name}PeerTarget = {ty};\n"));
    }
    let mut methods = String::new();
    if !actor.http.is_empty() {
        methods.push_str(&format!("  http(req: {{ readonly origin: {name}HttpOrigin; readonly method: \"GET\" | \"POST\" | \"PUT\" | \"PATCH\" | \"DELETE\" | \"HEAD\"; readonly path: string; readonly headers?: ListenHeader[]; readonly body?: string; readonly bodyBase64?: string; readonly json?: HttpJson; readonly parse?: \"text\" | \"json\" | \"base64\" }}): Promise<HttpCapAns>;\n"));
        granted = true;
    }
    if !actor.kv.is_empty() {
        methods.push_str(&format!("  kv(req: {name}KvReq): Promise<KvAns>;\n"));
        granted = true;
    }
    if !actor.crypto.is_empty() {
        methods.push_str(&format!("  crypto(req: {{ readonly op: \"sha256\" | \"ctEqual\" | \"hmacSign\" | \"hmacVerify\"; readonly data?: string; readonly a?: string; readonly b?: string; readonly key?: {name}CryptoKey; readonly signature?: string; readonly encoding?: \"hex\" | \"base64\" }}): Promise<CryptoAns>;\n"));
        granted = true;
    }
    if actor.timer {
        methods.push_str("  timer(afterMs: number): Promise<TimerAns>;\n");
        granted = true;
    }
    if !actor.boxes.is_empty() {
        methods.push_str(&format!(
            "  ask(box: {name}BoxName, fn: string, args: string[]): Promise<BoxTextAns>;\n"
        ));
        granted = true;
    }
    if !actor.peers.is_empty() {
        methods.push_str(&format!(
            "  peer(to: {name}PeerTarget, msg: string): Promise<PeerTextAns>;\n"
        ));
        granted = true;
    }
    if granted {
        out.push_str(&format!("export interface {name}Caps {{\n{methods}}}\n"));
    }
}

pub fn render_manifest(path: &Path) -> Result<(String, PathBuf), String> {
    let spec = load_manifest_spec(path)?;
    let hash = sha256_hex(&spec.raw_bytes);
    let mut out = shared_types(&hash);
    let mut actors = spec.actors.iter().collect::<Vec<_>>();
    actors.sort_by(|a, b| a.name.cmp(&b.name));
    let names = pascal_names(&actors);
    for actor in actors {
        let Some(name) = names.get(&actor.name) else {
            continue;
        };
        capability_lines(actor, name, &mut out);
    }
    let default_out = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".tts/caps.ts");
    Ok((out, default_out))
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
